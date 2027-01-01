#!/usr/bin/env python3
"""Sync protator's stable tunnels into an isolated home-gate config.

Polls the loopback protator export endpoint for its curated stable slice
(format=singbox), validates the result, renders a dedicated sing-box config
with its own VLESS inbound and fail-closed routing, validates that config with
`sing-box check`, atomically installs it, restarts the dedicated gate service
only when the config changed, and regenerates the separate subscription file.

The main home sing-box config, Xray, provider refresh and main subscription
are only read (users copied from the main VLESS inbound) and never written.
This script intentionally prints counts/status only: no credentials, UUIDs or
outbound lists.
"""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

EXPORT_BASE = os.environ.get("PROTATOR_EXPORT_URL", "http://127.0.0.1:18899/")
EXPORT_TOKEN = os.environ.get("PROTATOR_EXPORT_TOKEN", "")
EXPORT_CA = os.environ.get("PROTATOR_EXPORT_CA", "")
EXPORT_QUERY = "stable=1&format=singbox&count=1000"
EXPORT_MAX_BYTES = 1 << 20
EXPORT_TIMEOUT = 5.0

MAIN_CONFIG = Path(os.environ.get("PROTATOR_MAIN_CONFIG", "/etc/sing-box/config.json"))
GATE_DIR = Path(os.environ.get("PROTATOR_GATE_DIR", "/etc/protator-gate"))
GATE_CONFIG = GATE_DIR / "config.json"
SUB_PATH = Path(os.environ.get("PROTATOR_SUB_PATH", "/var/www/sub/protator.json"))
RULE_SET_DIR = Path(os.environ.get("PROTATOR_RULE_SET_DIR", "/etc/sing-box/rule-set"))
SINGBOX_BIN = os.environ.get("PROTATOR_SINGBOX_BIN", "/usr/local/bin/sing-box")
GATE_SERVICE = os.environ.get("PROTATOR_GATE_UNIT", "protator-gate.service")
PUBLIC_HOST = os.environ.get("PROTATOR_PUBLIC_HOST", "192.168.31.137")
PUBLIC_PORT = int(os.environ.get("PROTATOR_GATE_PORT", "8444"))
LOCK_PATH = Path(os.environ.get("PROTATOR_LOCK_PATH", "/run/protator-gate/sync.lock"))
ALERT_WEBHOOK = os.environ.get("PROTATOR_ALERT_WEBHOOK", "")
HOLD_ALERT_SECONDS = int(os.environ.get("PROTATOR_HOLD_ALERT_SECONDS", "600"))
HOLD_STATE_PATH = Path(
    os.environ.get("PROTATOR_HOLD_STATE", "/run/protator-gate/hold-since")
)

GATE_INBOUND_TAG = "lan-in-protator"
GATE_BIND = "0.0.0.0"
AUTO_TAG = "protator-auto"
DIRECT_TAG = "direct"
BLOCK_TAG = "block"
URLTEST_URL = "http://connectivitycheck.gstatic.com/generate_204"

ALLOWED_TYPES = {"vless", "trojan", "vmess", "shadowsocks", "hysteria2", "tuic"}
TYPE_KEYS = {
    "vless": {"type", "tag", "server", "server_port", "uuid", "flow", "tls", "transport"},
    "trojan": {"type", "tag", "server", "server_port", "password", "tls", "transport"},
    "vmess": {
        "type",
        "tag",
        "server",
        "server_port",
        "uuid",
        "security",
        "alter_id",
        "tls",
        "transport",
    },
    "shadowsocks": {"type", "tag", "server", "server_port", "method", "password"},
    "hysteria2": {"type", "tag", "server", "server_port", "password", "tls"},
    "tuic": {
        "type",
        "tag",
        "server",
        "server_port",
        "uuid",
        "password",
        "congestion_control",
        "udp_relay_mode",
        "zero_rtt_handshake",
        "heartbeat",
        "tls",
    },
}
TLS_KEYS = {"enabled", "server_name", "insecure", "utls", "reality", "alpn"}
UTLS_KEYS = {"enabled", "fingerprint"}
REALITY_KEYS = {"enabled", "public_key", "short_id"}
TRANSPORT_KEYS = {"type", "path", "headers"}
TRANSPORT_HEADER_KEYS = {"Host"}
RESERVED_TAGS = {AUTO_TAG, DIRECT_TAG, BLOCK_TAG}
TAG_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
USER_NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
RULE_SETS = (
    ("geosite-ads", "geosite-ads.srs"),
    ("geosite-ru", "geosite-ru.srs"),
    ("geoip-ru", "geoip-ru.srs"),
)
PRIVATE_CIDRS = [
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
]


class SyncError(RuntimeError):
    """Sanitized operator-facing sync failure."""


class TLSVerifyError(SyncError):
    """Export TLS certificate/CA verification failed (distinct alert kind)."""


def source_url() -> str:
    base = EXPORT_BASE.rstrip("/") + "/"
    return base + "?" + EXPORT_QUERY


def fetch_stable(url: str) -> list:
    headers = {"Accept": "application/json", "User-Agent": "protator-gate-sync/1"}
    if EXPORT_TOKEN:
        headers["Authorization"] = f"Bearer {EXPORT_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    handlers = [urllib.request.ProxyHandler({})]
    if url.lower().startswith("https://"):
        import ssl

        if EXPORT_CA:
            context = ssl.create_default_context(cafile=EXPORT_CA)
        else:
            context = ssl.create_default_context()
        handlers.append(urllib.request.HTTPSHandler(context=context))
    opener = urllib.request.build_opener(*handlers)
    try:
        with opener.open(req, timeout=EXPORT_TIMEOUT) as resp:
            if resp.status != 200:
                raise SyncError(f"source HTTP {resp.status}")
            data = resp.read(EXPORT_MAX_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise SyncError(f"source HTTP {exc.code}") from None
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", None)
        if reason.__class__.__name__ in {"SSLCertVerificationError", "SSLError"}:
            raise TLSVerifyError("source tls verification failed") from None
        raise SyncError("source unreachable") from None
    except (TimeoutError, OSError):
        raise SyncError("source unreachable") from None
    if len(data) > EXPORT_MAX_BYTES:
        raise SyncError("source response too large")
    try:
        doc = json.loads(data)
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise SyncError("source response is not valid JSON") from None
    if not isinstance(doc, list):
        raise SyncError("source response is not a JSON list")
    return doc


def _is_safe_text(value: object, max_len: int = 512) -> bool:
    return (
        isinstance(value, str)
        and 0 < len(value) <= max_len
        and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    )


def _check_tls(ob_type: str, tls: object, where: str) -> None:
    if not isinstance(tls, dict):
        raise SyncError(f"{where}: tls must be an object")
    unknown = set(tls) - TLS_KEYS
    if unknown:
        raise SyncError(f"{where}: unsupported tls field")
    if tls.get("enabled") is not True:
        raise SyncError(f"{where}: tls.enabled must be true")
    if "server_name" in tls and not _is_safe_text(tls["server_name"], 253):
        raise SyncError(f"{where}: bad tls.server_name")
    if "insecure" in tls:
        if not isinstance(tls["insecure"], bool):
            raise SyncError(f"{where}: bad tls.insecure")
        if tls["insecure"] and ob_type in {"hysteria2", "tuic"}:
            raise SyncError(f"{where}: insecure TLS is not allowed for {ob_type}")
    if "utls" in tls:
        if ob_type not in {"vless", "trojan", "vmess"}:
            raise SyncError(f"{where}: unsupported utls")
        utls = tls["utls"]
        if not isinstance(utls, dict) or set(utls) - UTLS_KEYS:
            raise SyncError(f"{where}: bad tls.utls")
        if utls.get("enabled") is not True or not _is_safe_text(
            utls.get("fingerprint"), 64
        ):
            raise SyncError(f"{where}: bad tls.utls fields")
    if "reality" in tls:
        if ob_type != "vless":
            raise SyncError(f"{where}: reality is only valid for vless")
        reality = tls["reality"]
        if not isinstance(reality, dict) or set(reality) - REALITY_KEYS:
            raise SyncError(f"{where}: bad tls.reality")
        if reality.get("enabled") is not True or not _is_safe_text(
            reality.get("public_key"), 256
        ):
            raise SyncError(f"{where}: bad tls.reality fields")
        if "short_id" in reality and not (
            isinstance(reality["short_id"], str)
            and len(reality["short_id"]) <= 64
            and re.fullmatch(r"[0-9a-fA-F]*", reality["short_id"])
        ):
            raise SyncError(f"{where}: bad tls.reality.short_id")
    if "alpn" in tls:
        if ob_type != "tuic":
            raise SyncError(f"{where}: alpn is only valid for tuic")
        alpn = tls["alpn"]
        if (
            not isinstance(alpn, list)
            or not 1 <= len(alpn) <= 8
            or not all(_is_safe_text(item, 64) for item in alpn)
        ):
            raise SyncError(f"{where}: bad tls.alpn")


def _check_transport(transport: object, where: str) -> None:
    if not isinstance(transport, dict):
        raise SyncError(f"{where}: transport must be an object")
    if set(transport) - TRANSPORT_KEYS:
        raise SyncError(f"{where}: unsupported transport field")
    if transport.get("type") != "ws":
        raise SyncError(f"{where}: unsupported transport type")
    if "path" in transport and not _is_safe_text(transport["path"], 512):
        raise SyncError(f"{where}: bad transport path")
    if "headers" in transport:
        headers = transport["headers"]
        if not isinstance(headers, dict) or set(headers) - TRANSPORT_HEADER_KEYS:
            raise SyncError(f"{where}: bad transport headers")
        if not _is_safe_text(headers.get("Host"), 253):
            raise SyncError(f"{where}: bad transport host header")


def validate_outbounds(doc: list) -> list[dict]:
    if len(doc) > 256:
        raise SyncError("source returned too many outbounds")
    seen: set[str] = set()
    out: list[dict] = []
    for idx, raw in enumerate(doc):
        where = f"outbound[{idx}]"
        if not isinstance(raw, dict):
            raise SyncError(f"{where}: not an object")
        ob_type = raw.get("type")
        if ob_type not in ALLOWED_TYPES:
            raise SyncError(f"{where}: unsupported type")
        unknown = set(raw) - TYPE_KEYS[ob_type]
        if unknown:
            raise SyncError(f"{where}: unsupported field for {ob_type}")
        tag = raw.get("tag")
        if (
            not isinstance(tag, str)
            or not TAG_RE.fullmatch(tag)
            or tag in RESERVED_TAGS
            or tag in seen
        ):
            raise SyncError(f"{where}: invalid or duplicate tag")
        seen.add(tag)
        server = raw.get("server")
        if not _is_safe_text(server, 253) or any(ch.isspace() for ch in server):
            raise SyncError(f"{where}: invalid server")
        port = raw.get("server_port")
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
        ):
            raise SyncError(f"{where}: invalid server_port")

        if ob_type == "vless":
            if not isinstance(raw.get("uuid"), str) or not UUID_RE.fullmatch(
                raw["uuid"]
            ):
                raise SyncError(f"{where}: invalid vless uuid")
            if "flow" in raw and not _is_safe_text(raw["flow"], 64):
                raise SyncError(f"{where}: invalid flow")
            if "tls" not in raw:
                raise SyncError(f"{where}: vless requires tls")
            _check_tls(ob_type, raw["tls"], where)
        elif ob_type == "trojan":
            if not _is_safe_text(raw.get("password"), 512):
                raise SyncError(f"{where}: invalid trojan password")
            if "tls" not in raw:
                raise SyncError(f"{where}: trojan requires tls")
            _check_tls(ob_type, raw["tls"], where)
        elif ob_type == "vmess":
            if not isinstance(raw.get("uuid"), str) or not UUID_RE.fullmatch(
                raw["uuid"]
            ):
                raise SyncError(f"{where}: invalid vmess uuid")
            if "security" in raw and not _is_safe_text(raw["security"], 64):
                raise SyncError(f"{where}: invalid vmess security")
            if "alter_id" in raw and (
                not isinstance(raw["alter_id"], int)
                or isinstance(raw["alter_id"], bool)
                or not 0 <= raw["alter_id"] <= 65535
            ):
                raise SyncError(f"{where}: invalid vmess alter_id")
            if "tls" not in raw:
                raise SyncError(f"{where}: vmess requires tls")
            _check_tls(ob_type, raw["tls"], where)
        elif ob_type == "shadowsocks":
            if not _is_safe_text(raw.get("method"), 64) or not _is_safe_text(
                raw.get("password"), 512
            ):
                raise SyncError(f"{where}: invalid shadowsocks fields")
        elif ob_type == "hysteria2":
            if "password" in raw and not isinstance(raw["password"], str):
                raise SyncError(f"{where}: invalid hysteria2 password")
            if "tls" not in raw:
                raise SyncError(f"{where}: hysteria2 requires tls")
            _check_tls(ob_type, raw["tls"], where)
        elif ob_type == "tuic":
            if not isinstance(raw.get("uuid"), str) or not UUID_RE.fullmatch(
                raw["uuid"]
            ):
                raise SyncError(f"{where}: invalid tuic uuid")
            if not _is_safe_text(raw.get("password"), 512):
                raise SyncError(f"{where}: invalid tuic password")
            if raw.get("congestion_control") not in {"cubic", "new_reno", "bbr"}:
                raise SyncError(f"{where}: invalid congestion_control")
            if raw.get("udp_relay_mode") not in {"native", "quic"}:
                raise SyncError(f"{where}: invalid udp_relay_mode")
            if "zero_rtt_handshake" in raw and not isinstance(
                raw["zero_rtt_handshake"], bool
            ):
                raise SyncError(f"{where}: invalid zero_rtt_handshake")
            if "heartbeat" in raw and not _is_safe_text(raw["heartbeat"], 32):
                raise SyncError(f"{where}: invalid heartbeat")
            if "tls" not in raw:
                raise SyncError(f"{where}: tuic requires tls")
            _check_tls(ob_type, raw["tls"], where)
        if "transport" in raw:
            _check_transport(raw["transport"], where)
        out.append(raw)
    # Sort so ordering-only export changes do not churn the gate config.
    return sorted(out, key=lambda item: item["tag"])


def load_main_users() -> list[dict]:
    try:
        doc = json.loads(MAIN_CONFIG.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        raise SyncError("cannot read main sing-box config") from None
    inbounds = doc.get("inbounds") if isinstance(doc, dict) else None
    if not isinstance(inbounds, list):
        raise SyncError("main sing-box config has no inbounds")
    inbound = next(
        (
            item
            for item in inbounds
            if isinstance(item, dict) and item.get("type") == "vless"
        ),
        None,
    )
    if inbound is None:
        raise SyncError("main sing-box config has no vless inbound")
    raw_users = inbound.get("users")
    if not isinstance(raw_users, list) or not raw_users:
        raise SyncError("main vless inbound has no users")
    users: list[dict] = []
    names: set[str] = set()
    for idx, raw in enumerate(raw_users):
        if not isinstance(raw, dict):
            raise SyncError(f"main user[{idx}] is not an object")
        name, uuid = raw.get("name"), raw.get("uuid")
        if (
            not isinstance(name, str)
            or not USER_NAME_RE.fullmatch(name)
            or name in names
        ):
            raise SyncError(f"main user[{idx}] has invalid or duplicate name")
        if not isinstance(uuid, str) or not UUID_RE.fullmatch(uuid):
            raise SyncError(f"main user[{idx}] has invalid uuid")
        names.add(name)
        users.append({"name": name, "uuid": uuid})
    return users


def load_rule_sets() -> list[dict]:
    sets = []
    for tag, filename in RULE_SETS:
        path = RULE_SET_DIR / filename
        if not path.is_file():
            raise SyncError(f"missing rule-set {filename}")
        sets.append(
            {
                "type": "local",
                "tag": tag,
                "format": "binary",
                "path": str(path),
            }
        )
    return sets


def build_gate_config(
    users: list[dict], outbounds: list[dict], rule_sets: list[dict]
) -> dict:
    tags = [ob["tag"] for ob in outbounds]
    fail_closed = not tags
    final_tag = BLOCK_TAG if fail_closed else AUTO_TAG

    config_outbounds: list[dict] = [
        {"type": "direct", "tag": DIRECT_TAG},
        {"type": "block", "tag": BLOCK_TAG},
        *outbounds,
    ]
    if not fail_closed:
        config_outbounds.append(
            {
                "type": "urltest",
                "tag": AUTO_TAG,
                "outbounds": tags,
                "url": URLTEST_URL,
                "interval": "60s",
                "tolerance": 100,
            }
        )

    return {
        "log": {"level": "warn", "timestamp": True},
        "inbounds": [
            {
                "type": "vless",
                "tag": GATE_INBOUND_TAG,
                "listen": GATE_BIND,
                "listen_port": PUBLIC_PORT,
                "users": users,
            }
        ],
        "outbounds": config_outbounds,
        "route": {
            "rules": [
                {"action": "sniff"},
                {"protocol": "dns", "action": "hijack-dns"},
                {"rule_set": ["geosite-ru"], "outbound": DIRECT_TAG},
                {"rule_set": ["geoip-ru"], "outbound": DIRECT_TAG},
                {"ip_is_private": True, "outbound": DIRECT_TAG},
            ],
            "final": final_tag,
            "rule_set": rule_sets,
            "default_domain_resolver": "dns-ru",
        },
        "dns": {
            "servers": [
                {"type": "udp", "tag": "dns-ru", "server": "77.88.8.8"},
                {
                    "type": "tcp",
                    "tag": "dns-tcp",
                    "server": "1.1.1.1",
                    "detour": final_tag,
                },
            ],
            "final": "dns-tcp",
            "rules": [
                {
                    "rule_set": "geosite-ads",
                    "action": "predefined",
                    "rcode": "NXDOMAIN",
                },
                {"rule_set": ["geosite-ru"], "server": "dns-ru"},
                {
                    "domain_suffix": [".ru", ".su", ".xn--p1ai"],
                    "server": "dns-ru",
                },
            ],
        },
    }


def build_subscription(users: list[dict]) -> list[dict]:
    profiles = []
    for user in users:
        profiles.append(
            {
                "remarks": f"protator-{user['name']}",
                "log": {"loglevel": "warning"},
                "inbounds": [
                    {
                        "tag": "socks",
                        "port": 10808,
                        "listen": "127.0.0.1",
                        "protocol": "socks",
                        "settings": {"auth": "noauth", "udp": True},
                        "sniffing": {
                            "enabled": True,
                            "destOverride": ["http", "tls", "quic"],
                            "routeOnly": True,
                        },
                    },
                    {
                        "tag": "http",
                        "port": 10809,
                        "listen": "127.0.0.1",
                        "protocol": "http",
                        "settings": {"allowTransparent": False},
                    },
                ],
                "outbounds": [
                    {
                        "tag": "proxy",
                        "protocol": "vless",
                        "settings": {
                            "vnext": [
                                {
                                    "address": PUBLIC_HOST,
                                    "port": PUBLIC_PORT,
                                    "users": [
                                        {"id": user["uuid"], "encryption": "none"}
                                    ],
                                }
                            ]
                        },
                        "streamSettings": {"network": "tcp", "security": "none"},
                    },
                    {"tag": "direct", "protocol": "freedom", "settings": {}},
                    {"tag": "block", "protocol": "blackhole", "settings": {}},
                ],
                "dns": {
                    "queryStrategy": "UseIPv4",
                    "servers": [
                        {
                            "address": "https+local://77.88.8.8/dns-query",
                            "domains": [
                                "regexp:.*\\.ru$",
                                "regexp:.*\\.su$",
                                "regexp:.*\\.xn--p1ai$",
                            ],
                            "skipFallback": True,
                        },
                        {"address": "https://1.1.1.1/dns-query", "skipFallback": True},
                    ],
                },
                "routing": {
                    "domainStrategy": "AsIs",
                    "rules": [
                        {"type": "field", "ip": PRIVATE_CIDRS, "outboundTag": "direct"}
                    ],
                },
            }
        )
    return profiles


def render_json(doc: object) -> bytes:
    return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def collect_secrets(config: dict) -> set[str]:
    values: set[str] = set()

    def walk(node: object, key: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                walk(v, k)
        elif isinstance(node, list):
            for item in node:
                walk(item, key)
        elif isinstance(node, str) and key.lower() in {
            "uuid",
            "password",
            "auth",
            "public_key",
            "short_id",
        }:
            if len(node) >= 6:
                values.add(node)

    walk(config)
    return values


def sanitize(text: str, secrets: set[str]) -> str:
    for value in sorted(secrets, key=len, reverse=True):
        text = text.replace(value, "<redacted>")
    return text


def validate_with_singbox(
    rendered: bytes, temp_dir: Path | None, secrets: set[str]
) -> None:
    try:
        if temp_dir is not None:
            temp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, name = tempfile.mkstemp(prefix=".gate-check-", suffix=".json", dir=temp_dir)
    except OSError:
        raise SyncError("cannot create validation temp file") from None
    path = Path(name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            result = subprocess.run(
                [SINGBOX_BIN, "check", "-c", str(path)],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise SyncError("cannot run sing-box check") from None
        if result.returncode != 0:
            detail = sanitize((result.stderr or result.stdout or "").strip(), secrets)
            detail = " ".join(detail.split())[:300]
            raise SyncError(f"sing-box check failed rc={result.returncode}: {detail}")
    finally:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
            os.fchmod(handle.fileno(), mode)
        os.replace(tmp_path, path)
        try:
            dfd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except OSError:
            return
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def restart_service() -> None:
    if not GATE_SERVICE:
        return
    try:
        result = subprocess.run(
            ["systemctl", "restart", GATE_SERVICE],
            capture_output=True,
            text=True,
            timeout=25,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        raise SyncError(f"cannot restart {GATE_SERVICE}") from None
    if result.returncode != 0:
        detail = " ".join((result.stderr or "").split())[:200]
        raise SyncError(
            f"restart {GATE_SERVICE} failed rc={result.returncode}: {detail}"
        )
    # Type=simple makes `systemctl restart` return as soon as the process is
    # spawned; require the unit to stay active for a beat so a bind/runtime
    # failure that exits milliseconds later still triggers the rollback.
    deadline = time.monotonic() + 4.0
    active_since: float | None = None
    while True:
        try:
            probe = subprocess.run(
                ["systemctl", "is-active", "--quiet", GATE_SERVICE],
                capture_output=True,
                timeout=5,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            raise SyncError(f"cannot verify {GATE_SERVICE} after restart") from None
        now = time.monotonic()
        if probe.returncode == 0:
            if active_since is None:
                active_since = now
            elif now - active_since >= 1.0:
                return
        else:
            active_since = None
        if now >= deadline:
            raise SyncError(f"{GATE_SERVICE} is not active after restart")
        time.sleep(0.25)


def install_config(rendered: bytes, old_bytes: bytes | None) -> None:
    backup = GATE_DIR / "config.json.bak"
    if old_bytes is not None:
        atomic_write(backup, old_bytes, 0o600)
    try:
        atomic_write(GATE_CONFIG, rendered, 0o600)
        restart_service()
    except SyncError:
        # Put the last known-good config back; best-effort restart old unit.
        try:
            if old_bytes is not None:
                atomic_write(GATE_CONFIG, old_bytes, 0o600)
            else:
                GATE_CONFIG.unlink(missing_ok=True)
        except OSError:
            pass
        try:
            restart_service()
        except SyncError:
            pass
        raise


def gate_config_is_active(raw: bytes | None) -> bool:
    """Report whether a rendered gate config carries a live urltest group."""
    if not raw:
        return False
    try:
        cfg = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    if not isinstance(cfg, dict):
        return False
    outbounds = cfg.get("outbounds")
    if not isinstance(outbounds, list):
        return False
    return any(isinstance(ob, dict) and ob.get("tag") == AUTO_TAG for ob in outbounds)


def send_webhook(kind: str, severity: str, message: str) -> bool:
    """Post one alert event. The webhook URL is a secret and is never logged."""
    if not ALERT_WEBHOOK:
        return False
    payload = json.dumps(
        {
            "kind": kind,
            "severity": severity,
            "message": message,
            "time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
    ).encode("utf-8")
    try:
        # Request construction is inside the handler: a malformed URL raises
        # ValueError, and an uncaught traceback would echo the secret URL.
        req = urllib.request.Request(
            ALERT_WEBHOOK,
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=5.0) as resp:
            return 200 <= resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        print("gate-sync: alert delivery failed", file=sys.stderr, flush=True)
        return False


def update_hold_state(hold: bool, now: float | None = None, reason: str = "") -> bool:
    """Track how long the gate has been in hold and alert once past the threshold.

    The timer runs every 2 minutes, so the start of a hold is remembered in a
    small state file and removed as soon as the export recovers. reason="tls"
    turns the alert kind into gate_tls so a CA/certificate mismatch is
    distinguishable from an empty stable slice. Returns True when this run
    delivered the alert.
    """
    now = time.time() if now is None else now
    if not hold:
        try:
            HOLD_STATE_PATH.unlink(missing_ok=True)
        except OSError:
            pass
        return False
    state = {}
    try:
        state = json.loads(HOLD_STATE_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        state = {}
    since = state.get("since") if isinstance(state, dict) else None
    # bool is an int subclass; a corrupt {"since": true} must not read as an
    # ancient epoch, and a clock jump backwards (since > now) restarts the hold.
    if isinstance(since, bool) or not isinstance(since, (int, float)) or since > now:
        since = now
    if reason and reason != state.get("reason"):
        state = {"since": since, "reason": reason}
    hold_reason = state.get("reason") if isinstance(state, dict) else ""
    if hold_reason not in ("", "tls"):
        hold_reason = ""
    alerted = bool(isinstance(state, dict) and state.get("alerted"))
    sent = False
    if not alerted and now - since >= HOLD_ALERT_SECONDS:
        if hold_reason == "tls":
            kind = "gate_tls"
            message = (
                "gate-sync: export TLS verification failed (CA/certificate mismatch) "
                f"for {int(now - since)}s; check PROTATOR_EXPORT_CA and certificate "
                "rotation - holding last active gate config"
            )
        else:
            kind = "gate_hold"
            message = (
                f"gate-sync: no fresh stable config for {int(now - since)}s "
                "(stable slice empty or sync failing); holding last active gate config"
            )
        sent = send_webhook(kind, "warning", message)
        if sent:
            alerted = True
    try:
        HOLD_STATE_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        tmp = HOLD_STATE_PATH.with_name(HOLD_STATE_PATH.name + ".tmp")
        out = {"since": since, "alerted": alerted}
        if hold_reason:
            out["reason"] = hold_reason
        tmp.write_text(json.dumps(out), encoding="utf-8")
        os.replace(tmp, HOLD_STATE_PATH)
    except OSError:
        print("gate-sync: hold state write failed", file=sys.stderr, flush=True)
    return sent


def sync(dry_run: bool) -> int:
    url = source_url()
    doc = fetch_stable(url)
    outbounds = validate_outbounds(doc)
    users = load_main_users()
    rule_sets = load_rule_sets()

    config = build_gate_config(users, outbounds, rule_sets)
    rendered_config = render_json(config)
    rendered_sub = render_json(build_subscription(users))

    old_config = None
    if GATE_CONFIG.is_file():
        try:
            old_config = GATE_CONFIG.read_bytes()
        except OSError:
            raise SyncError("cannot read existing gate config") from None
    # A transient empty stable slice (typically during a protator restart or
    # right after it) must not wipe a working gate: hold the last active config
    # until the export produces a fresh stable list again. Fail-closed still
    # applies when there is no prior active config.
    hold = (not outbounds) and gate_config_is_active(old_config)
    if hold:
        config_changed = False
    else:
        config_changed = old_config is None or old_config != rendered_config

    sub_changed = True
    if SUB_PATH.is_file():
        try:
            sub_changed = SUB_PATH.read_bytes() != rendered_sub
        except OSError:
            raise SyncError("cannot read existing subscription") from None

    secrets = collect_secrets(config)
    if dry_run:
        with tempfile.TemporaryDirectory(prefix="protator-gate-dry-") as tmp:
            validate_with_singbox(rendered_config, Path(tmp), secrets)
    elif config_changed:
        GATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(GATE_DIR, 0o700)
        except OSError:
            pass
        validate_with_singbox(rendered_config, GATE_DIR, secrets)
        install_config(rendered_config, old_config)

    if not dry_run and sub_changed:
        atomic_write(SUB_PATH, rendered_sub, 0o644)

    if hold:
        state = "hold"
    elif outbounds:
        state = "active"
    else:
        state = "fail-closed"
    if not dry_run:
        update_hold_state(hold)
    print(
        f"gate-sync: stable={len(outbounds)} profiles={len(users)} state={state} "
        f"config={'changed' if config_changed else 'unchanged'} "
        f"subscription={'changed' if sub_changed else 'unchanged'}"
        + (" dry-run" if dry_run else "")
    )
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="fetch and validate, but write nothing and restart nothing",
    )
    args = parser.parse_args(argv)

    lock_handle = None
    try:
        if not args.dry_run:
            LOCK_PATH.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            lock_handle = open(LOCK_PATH, "a+", encoding="utf-8")
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                print("gate-sync: another run holds the lock", flush=True)
                return 0
        return sync(args.dry_run)
    except TLSVerifyError as exc:
        print(f"gate-sync: {exc}", file=sys.stderr, flush=True)
        if not args.dry_run:
            update_hold_state(True, reason="tls")
        return 1
    except SyncError as exc:
        print(f"gate-sync: {exc}", file=sys.stderr, flush=True)
        if not args.dry_run:
            # A fetch/validate/install failure leaves the previous gate config
            # in place: count it towards the same hold clock so a long source
            # outage alerts instead of staying silent.
            update_hold_state(True)
        return 1
    finally:
        if lock_handle is not None:
            try:
                fcntl.flock(lock_handle.fileno(), fcntl.LOCK_UN)
            finally:
                lock_handle.close()


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
