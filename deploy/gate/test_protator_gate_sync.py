import importlib.util
import json
import pathlib
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer


def load_module():
    path = pathlib.Path(__file__).with_name("protator-gate-sync.py")
    spec = importlib.util.spec_from_file_location("protator_gate_sync", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class GateConfigActiveTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()

    def test_active_config(self):
        cfg = {
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
                {"type": "urltest", "tag": self.mod.AUTO_TAG, "outbounds": ["pt-1"]},
            ]
        }
        raw = json.dumps(cfg).encode()
        self.assertTrue(self.mod.gate_config_is_active(raw))

    def test_fail_closed_config(self):
        cfg = {
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "block", "tag": "block"},
            ]
        }
        raw = json.dumps(cfg).encode()
        self.assertFalse(self.mod.gate_config_is_active(raw))

    def test_invalid_or_missing(self):
        self.assertFalse(self.mod.gate_config_is_active(None))
        self.assertFalse(self.mod.gate_config_is_active(b""))
        self.assertFalse(self.mod.gate_config_is_active(b"not json"))
        self.assertFalse(self.mod.gate_config_is_active(b"[]"))


class _CaptureHandler(BaseHTTPRequestHandler):
    received = []

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        type(self).received.append((self.headers.get("Content-Type"), body))
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


class GateHoldAlertTest(unittest.TestCase):
    def setUp(self):
        self.mod = load_module()
        self.tmp = tempfile.TemporaryDirectory()
        self.mod.HOLD_STATE_PATH = pathlib.Path(self.tmp.name) / "hold-since"
        self.mod.HOLD_ALERT_SECONDS = 600
        self.mod.ALERT_WEBHOOK = ""

    def tearDown(self):
        self.tmp.cleanup()

    def test_hold_alerts_once_after_threshold(self):
        calls = []
        self.mod.send_webhook = lambda kind, sev, msg: (
            calls.append((kind, sev, msg)) or True
        )
        # First hold starts the clock, no alert yet.
        self.assertFalse(self.mod.update_hold_state(True, now=1000.0))
        # Inside the threshold: nothing sent.
        self.assertFalse(self.mod.update_hold_state(True, now=1300.0))
        # Past the threshold: one alert.
        self.assertTrue(self.mod.update_hold_state(True, now=1700.0))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "gate_hold")
        # Still holding: no repeat in the same episode.
        self.assertFalse(self.mod.update_hold_state(True, now=1800.0))
        self.assertEqual(len(calls), 1)
        # Recovery clears the state.
        self.assertFalse(self.mod.update_hold_state(False, now=1900.0))
        self.assertFalse(self.mod.HOLD_STATE_PATH.exists())
        # A fresh hold starts a new clock.
        self.assertFalse(self.mod.update_hold_state(True, now=2000.0))
        self.assertFalse(self.mod.update_hold_state(True, now=2200.0))
        self.assertEqual(len(calls), 1)

    def test_tls_hold_uses_gate_tls_kind(self):
        calls = []
        self.mod.send_webhook = lambda kind, sev, msg: (
            calls.append((kind, sev, msg)) or True
        )
        self.assertFalse(self.mod.update_hold_state(True, now=1000.0, reason="tls"))
        self.assertTrue(self.mod.update_hold_state(True, now=1700.0, reason="tls"))
        self.assertEqual(len(calls), 1)
        self.assertEqual(calls[0][0], "gate_tls")
        self.assertIn("TLS verification", calls[0][2])

    def test_hold_retries_when_delivery_fails(self):
        self.mod.send_webhook = lambda kind, sev, msg: False
        self.assertFalse(self.mod.update_hold_state(True, now=1000.0))
        self.assertFalse(self.mod.update_hold_state(True, now=1700.0))
        # Next tick tries again because the previous delivery failed.
        calls = []
        self.mod.send_webhook = lambda kind, sev, msg: calls.append(kind) or True
        self.assertTrue(self.mod.update_hold_state(True, now=1800.0))
        self.assertEqual(calls, ["gate_hold"])

    def test_send_webhook_posts_event_payload(self):
        _CaptureHandler.received = []
        srv = HTTPServer(("127.0.0.1", 0), _CaptureHandler)
        thread = threading.Thread(target=srv.serve_forever, daemon=True)
        thread.start()
        try:
            self.mod.ALERT_WEBHOOK = f"http://127.0.0.1:{srv.server_port}/hook"
            self.assertTrue(
                self.mod.send_webhook("load_smoke", "critical", "front http failed")
            )
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(len(_CaptureHandler.received), 1)
        ctype, body = _CaptureHandler.received[0]
        self.assertEqual(ctype, "application/json")
        doc = json.loads(body)
        self.assertEqual(doc["kind"], "load_smoke")
        self.assertEqual(doc["severity"], "critical")
        self.assertIn("http failed", doc["message"])
        self.assertIn("time", doc)

    def test_send_webhook_disabled(self):
        self.assertFalse(self.mod.send_webhook("gate_hold", "warning", "x"))

    def test_send_webhook_malformed_url_is_contained(self):
        # A malformed URL must not raise out of send_webhook or echo itself.
        self.mod.ALERT_WEBHOOK = "not a url with secret-token"
        self.assertFalse(self.mod.send_webhook("gate_hold", "warning", "x"))

    def test_corrupt_state_bool_and_future_clock_reset_since(self):
        calls = []
        self.mod.send_webhook = lambda kind, sev, msg: calls.append(kind) or True
        self.mod.HOLD_STATE_PATH.write_text(
            json.dumps({"since": True, "alerted": False}), encoding="utf-8"
        )
        # A bool since must not be read as an ancient epoch: the clock starts now.
        self.assertFalse(self.mod.update_hold_state(True, now=1000.0))
        self.assertFalse(self.mod.update_hold_state(True, now=1599.0))
        self.assertTrue(self.mod.update_hold_state(True, now=1600.0))
        self.assertEqual(len(calls), 1)

        self.mod.HOLD_STATE_PATH.write_text(
            json.dumps({"since": 5000.0, "alerted": False}), encoding="utf-8"
        )
        # Future timestamp (clock jump backwards) restarts the hold clock.
        self.assertFalse(self.mod.update_hold_state(True, now=1000.0))
        self.mod.HOLD_STATE_PATH.unlink()


class GateOutboundValidationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_module()

    def test_vmess_with_ws_transport_is_accepted(self):
        doc = [
            {
                "type": "vmess",
                "tag": "pt-abc1234567",
                "server": "198.51.100.10",
                "server_port": 443,
                "uuid": "11111111-2222-3333-4444-555555555555",
                "security": "auto",
                "alter_id": 0,
                "tls": {
                    "enabled": True,
                    "server_name": "example.test",
                    "insecure": True,
                    "utls": {"enabled": True, "fingerprint": "chrome"},
                },
                "transport": {
                    "type": "ws",
                    "path": "/ws",
                    "headers": {"Host": "example.test"},
                },
            }
        ]
        out = self.mod.validate_outbounds(doc)
        self.assertEqual(len(out), 1)
        self.assertEqual(out[0]["type"], "vmess")

    def test_vmess_requires_tls_and_uuid(self):
        base = {
            "type": "vmess",
            "tag": "pt-abc1234567",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
        }
        with self.assertRaises(self.mod.SyncError):
            self.mod.validate_outbounds([base])
        bad_uuid = dict(base, uuid="not-a-uuid", tls={"enabled": True})
        with self.assertRaises(self.mod.SyncError):
            self.mod.validate_outbounds([bad_uuid])

    def test_transport_rejects_unknown_fields(self):
        base = {
            "type": "vless",
            "tag": "pt-abc1234567",
            "server": "198.51.100.10",
            "server_port": 443,
            "uuid": "11111111-2222-3333-4444-555555555555",
            "tls": {"enabled": True, "insecure": True},
            "transport": {"type": "ws", "path": "/ws", "headers": {"X": "bad"}},
        }
        with self.assertRaises(self.mod.SyncError):
            self.mod.validate_outbounds([base])


if __name__ == "__main__":
    unittest.main()
