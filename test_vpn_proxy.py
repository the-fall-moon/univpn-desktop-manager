import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import uuid
import winreg

import vpn_proxy as proxy


class ProxyBypassTests(unittest.TestCase):
    def setUp(self):
        private = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(proxy.vpn, "PRIVATE", private))
        path = "Software\\UniVPN-Test-" + uuid.uuid4().hex
        self.enterContext(patch.object(proxy, "INTERNET", path))
        self.addCleanup(winreg.DeleteKey, winreg.HKEY_CURRENT_USER, path)
        self.key = self.enterContext(winreg.CreateKey(winreg.HKEY_CURRENT_USER, path))
        self.notify = self.enterContext(patch.object(proxy, "notify_windows"))
        self.rows = {"one": {"targets": ["192.0.2.7/32"]}, "two": {"targets": ["10.0.0.0/8"]}}
        for name in self.rows:
            (private / name).mkdir()
            (private / name / "profile.json").write_text(json.dumps({"name": name}))

    def assign(self, text):
        winreg.SetValueEx(self.key, "ProxyOverride", 0, winreg.REG_SZ, text)

    def sync(self, *connected):
        states = {name: "已连接" if name in connected else "未连接" for name in self.rows}
        with patch.object(proxy.vpn, "status", return_value=states):
            self.assertEqual(proxy.refresh(self.rows), (states, ""))
        return proxy.read_override(self.key)

    def test_independent_stops_and_exact_restore(self):
        original = "localhost; *.example.org ;<local>;"
        self.assign(original)
        together = self.sync("one", "two")
        self.assertIn("192.0.2.7", together)
        self.assertIn("10.*", together)
        self.assertEqual(self.sync("one", "two"), together)
        self.notify.assert_called_once()
        self.assertEqual(self.sync("two"), original + "10.*;")
        self.assertEqual(self.sync(), original)
        self.sync("two", "one")
        self.assertEqual(self.sync("one"), original + "192.0.2.7;")
        self.assertEqual(self.sync(), original)

    def test_existing_rule_is_never_owned(self):
        original = "localhost;10.*;*.example.org;192.0.*"
        self.assign(original)
        self.assertEqual(self.sync("one", "two"), original)
        self.assertEqual(self.sync(), original)
        self.notify.assert_not_called()

    def test_shared_rule_and_per_profile_switch(self):
        self.rows["one"]["targets"].append("10.0.0.0/8")
        self.assertEqual(self.sync("one", "two").count("10.*"), 1)
        proxy.set_enabled("one", False)
        self.assertEqual(self.sync("one", "two"), "10.*")
        self.assertIsNone(self.sync("one"))
        proxy.set_enabled("one", True)
        self.assertIn("192.0.2.7", self.sync("one"))
        self.assertIsNone(self.sync())

    def test_clash_rewrite_and_concurrent_user_additions(self):
        self.assign("old.example")
        self.sync("one", "two")
        self.assign("replacement.example")
        updated = self.sync("one", "two")
        self.assertEqual(updated, "replacement.example;10.*;192.0.2.7")
        self.assign(updated + ";extra.example")
        self.assertEqual(self.sync(), "replacement.example;extra.example")

    def test_unready_and_deleted_profiles(self):
        self.assign("")
        self.sync("one", "two")
        del self.rows["two"]
        proxy.reconcile(self.rows, {"one": "状态未知"})
        self.assertEqual(proxy.read_override(self.key), "192.0.2.7")
        proxy.reconcile(self.rows, {"one": "待配路由"})
        self.assertEqual(proxy.read_override(self.key), "")

    def test_split_partial_octets_without_widening(self):
        self.assertEqual(list(proxy.patterns(["172.16.0.0/12"])),
                         [f"172.{i}.*" for i in range(16, 32)])
        self.assertEqual(list(proxy.patterns(["192.0.2.128/31", "192.0.3.0/24"])),
                         ["192.0.2.128", "192.0.2.129", "192.0.3.*"])
        with self.assertRaises(ValueError):
            list(proxy.patterns(["0.0.0.0/0"]))
