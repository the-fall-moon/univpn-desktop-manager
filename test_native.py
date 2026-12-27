import hashlib
import json
from pathlib import Path
import runpy
import sys
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

import vpn_credentials as vault
import vpn_native as native
import vpn_proxy as proxy


class NativeProfiles(unittest.TestCase):
    def setUp(self):
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(native, "ROOT", self.base))
        self.enterContext(patch.object(native, "PRIVATE", self.base / "profiles"))
        self.enterContext(patch.object(proxy, "vpn", native))
        self.enterContext(patch.object(native, "_event", return_value=False))
        self.config = native.network_config("demo", "vpn.example.org:443", "192.0.2.0/24", "")

    def test_native_identity_binding(self):
        with patch.object(native.secrets, "token_hex", return_value="0"*32):
            native.create("demo", self.config)
        folder = native.profile_dir("demo")
        scope = "vpn.example.org\n443\n\n" + "0"*32
        target = native.vault_target(folder)
        self.assertEqual(target, "UniVPN Desktop 2/demo/" + hashlib.sha256(scope.encode()).hexdigest())
        with patch.object(vault, "forget") as forget:
            native.edit("demo", dict(self.config, allowed_cidrs=["192.0.2.4/32"]), native.profiles()["demo"])
            self.assertEqual(target, native.vault_target(folder))
            forget.assert_not_called()
            native.edit("demo", dict(self.config, port=8443), native.profiles()["demo"])
            self.assertNotEqual(target, native.vault_target(folder))
            forget.assert_called_once_with(target)

    def test_import_does_not_modify_original_or_copy_keys(self):
        old = self.base / "old" / "demo"
        old.mkdir(parents=True)
        (old / "profile.json").write_text('{"name":"demo"}')
        (old / "vpn.json").write_text(json.dumps(self.config))
        (old / "univpn-demo.conf").write_text("PrivateKey = never-copy\nPublicKey = fixture\n")
        (old / "proxy-bypass.disabled").touch()
        before = {p: p.read_bytes() for p in old.iterdir()}
        with patch.object(vault, "read", return_value={"UserName": "test", "CredentialBlob": "mock".encode("utf-16-le")}), \
                patch.object(vault, "save") as save, patch.object(vault, "forget") as forget:
            native.import_profiles(old.parent)
            dest = native.profile_dir("demo")
            save.assert_called_once_with(native.vault_target(dest), "test", "mock")
            native.import_profiles(old.parent)
            save.assert_called_once()
            forget.assert_not_called()
            self.assertFalse(proxy.enabled("demo"))
            self.assertEqual(set(p.name for p in dest.iterdir()), {"profile.json", "proxy-bypass.disabled"})
            text = (dest / "profile.json").read_text()
            self.assertNotIn("never-copy", text)
            self.assertNotIn("mock", text)
            native.archive("demo")
            forget.assert_called_once()
            self.assertFalse(native.profiles())
        self.assertEqual(before, {p: p.read_bytes() for p in old.iterdir()})

    def test_two_labs_choose_separate_local_ips(self):
        native.create("one", self.config)
        native.create("two", dict(self.config,allowed_cidrs=["203.0.113.0/24"]))
        rows = native.profiles()
        self.assertNotEqual(rows["one"]["client"], rows["two"]["client"])
        self.assertEqual(native.status(rows), {"one":"未连接","two":"未连接"})

    def test_invalid_routes(self):
        for n in ("0.0.0.0/0","192.0.2.0/24,192.0.2.3","203.0.113.1","127.0.0.1"):
            with self.subTest(target=n), self.assertRaises(ValueError):
                native.network_config("demo", "203.0.113.1:443", n, "")

    def test_discovery_without_secrets_or_connection(self):
        native.create("demo", self.config)
        with patch.object(native.subprocess,"run") as run, patch.object(native,"_launch") as launch, \
                patch.object(vault,"read") as read:
            run.return_value.returncode=0
            run.return_value.stdout="Legacy\n"
            self.assertEqual(native.probe("demo"), "Legacy")
            self.assertEqual(run.call_args.args[0][1:], ["probe", "demo"])
            read.assert_not_called()
            launch.assert_not_called()
            self.assertEqual(native.profiles()["demo"]["protocol"],"Legacy")
            native._act("demo", "Connect")
            launch.assert_called_once()
            run.assert_called_once()

    def test_stop_or_pending_sms_cannot_start_a_new_login(self):
        native.create("demo", self.config)
        with patch.object(native, "_launch") as launch, patch.object(native,"_event",side_effect=[True,True,True,False]) as sig:
            with self.assertRaises(RuntimeError):
                native._act("demo","Connect")
            native._act("demo","Stop")
            self.assertEqual(sig.call_args_list[2].args[1:],("stop",True))
            launch.assert_not_called()

    def test_native_window_uses_both_protocols(self):
        native.create("lab1", self.config)
        native.create("lab2", dict(self.config,allowed_cidrs=["203.0.113.0/24"]))
        with patch.object(sys, "argv", ["vpn-manager.pyw","--native"]):
            ui=runpy.run_path(str(Path(__file__).with_name("vpn-manager.pyw")))
        root=tk.Tk()
        self.addCleanup(root.destroy)
        root.withdraw()
        with patch.object(ui["Manager"], "refresh"),patch.object(native, "terminal") as launch:
            app=ui["Manager"](root)
            header = app.close_settings.master
            actions = [w.cget("text") for w in header.winfo_children() if isinstance(w, tk.Button)]
            self.assertEqual(actions, ["关闭偏好"])
            self.assertTrue(root.bind("<Control-i>"))
            self.assertIn("新建连接", app.add.cget("text"))
            launch.assert_not_called()
            app.states=native.status(app.rows)
            for name,mode in [("lab1","V1"),("lab2","Legacy")]:
                app.rows[name]["protocol"]=mode
                app.active=name
                app.render()
                self.assertEqual(app.state(name),"未连接")
            app.connect_labs()
            launch.assert_called_once_with("lab1","Connect")
            self.assertEqual(app.pending, ["lab2"])
            app.processes.clear()
            app.next_lab()
            self.assertEqual(launch.call_args.args,("lab2","Connect"))
            self.assertFalse(app.pending)
