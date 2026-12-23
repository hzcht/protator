import importlib.util
import json
import pathlib
import unittest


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


if __name__ == "__main__":
    unittest.main()
