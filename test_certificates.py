"""Loopback engine tests live in windows/engine. Mock all user state here."""
from pathlib import Path
import runpy
import subprocess
import tempfile
import time
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import patch

import vpn_credentials as vault
import vpn_native as vpn
from vpn_config import normalize_pin

GUI = runpy.run_path(str(Path(__file__).with_name("vpn-manager.pyw")))
PIN = "ab72" * 16
OBSERVED = subprocess.CompletedProcess([], 30, PIN + "\n", "untrusted")
OK = subprocess.CompletedProcess([], 0, "Legacy\n", "")


def descendants(w):
    for child in w.winfo_children():
        yield child
        yield from descendants(child)


class CertificateTests(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(vpn, "PRIVATE", folder))
        self.signal = self.enterContext(patch.object(vpn, "_event", return_value=False))
        self.run_engine = self.enterContext(patch.object(vpn.subprocess, "run", return_value=OBSERVED))
        self.read = self.enterContext(patch.object(vault, "read"))
        self.forget = self.enterContext(patch.object(vault, "forget"))
        self.launch = self.enterContext(patch.object(vpn, "_launch"))
        config = vpn.network_config("demo", "vpn.example.org:443", "192.0.2.0/24", "")
        vpn.create("demo", config)
        self.folder = vpn.profile_dir("demo")
        self.before = vpn._read(self.folder)

    def tearDown(self):
        self.read.assert_not_called()
        self.launch.assert_not_called()
        self.assertTrue(all(c.args[0][1] == "probe" for c in self.run_engine.call_args_list))

    def review(self):
        with self.assertRaises(vpn.CertificateReview) as caught:
            vpn.probe("demo")
        return caught.exception

    def test_confirmed_pin_requires_fresh_handshake_and_only_changes_one_profile(self):
        vpn.create("other", vpn.network_config("other", "other.example.org", "198.51.100.9", ""))
        other = vpn.profiles()["other"]
        old_target = vpn.vault_target(self.folder)
        error = self.review()
        self.assertEqual(vpn._read(self.folder), self.before)
        self.forget.assert_not_called()
        self.run_engine.return_value = OK
        supplied = ":".join(["AB", "72"] * 16)
        self.assertEqual(vpn.verify_and_save(error, supplied), "Legacy")
        self.assertEqual(self.run_engine.call_args.args[0][1:], ["probe", "demo", PIN])
        self.assertEqual(vpn._read(self.folder), dict(self.before, pin=PIN, protocol="Legacy"))
        self.assertEqual(vpn.profiles()["other"], other)
        self.assertNotEqual(vpn.vault_target(self.folder), old_target)
        self.forget.assert_called_once_with(old_target)

    def test_wrong_pin_invalid_input_or_changed_profile_never_rechecks(self):
        review = self.review()
        for text in ["", PIN[:40], "f"*64, PIN+"00", "zz"*32]:
            with self.subTest(text=text), self.assertRaises(ValueError):
                vpn.verify_and_save(review, text)
        self.signal.return_value = True
        with self.assertRaises(ValueError):
            vpn.verify_and_save(review, PIN)
        self.signal.return_value = False
        vpn._write(self.folder, dict(self.before, port=8443))
        with self.assertRaises(ValueError):
            vpn.verify_and_save(review, PIN)
        self.run_engine.assert_called_once()
        self.assertFalse(vpn._read(self.folder)["pin"])
        self.forget.assert_not_called()

    def test_changed_certificate_or_invalid_protocol_during_recheck_fails_closed(self):
        review = self.review()
        for rc, stdout in [(31, ""), (30, PIN), (0, "unexpected")]:
            self.run_engine.return_value = subprocess.CompletedProcess([], rc, stdout, "declined")
            with self.assertRaises(RuntimeError) as failure:
                vpn.verify_and_save(review, PIN)
            self.assertNotIsInstance(failure.exception, vpn.CertificateReview)
            self.assertEqual(vpn._read(self.folder), self.before)
        self.forget.assert_not_called()

    def test_never_replace_existing_pin_or_offer_review_on_other_failures(self):
        for rc, stdout in [(31, PIN), (32, PIN), (33, PIN), (30, "truncated")]:
            self.run_engine.return_value = subprocess.CompletedProcess([], rc, stdout, "declined")
            with self.assertRaises(RuntimeError) as failure:
                vpn.probe("demo")
            self.assertNotIsInstance(failure.exception, vpn.CertificateReview)
        vpn._write(self.folder, dict(self.before, pin="f"*64))
        self.run_engine.return_value = OBSERVED
        with self.assertRaises(RuntimeError) as failure:
            vpn.probe("demo")
        self.assertNotIsInstance(failure.exception, vpn.CertificateReview)
        self.assertEqual(vpn._read(self.folder)["pin"], "f"*64)
        self.forget.assert_not_called()

    def test_manual_edit_normalizes_full_fingerprint(self):
        for delimiter in (" ", "-", ":"):
            formatted = delimiter.join(["AB", "72"] * 16)
            config = vpn.network_config("other", "example.org", "198.51.100.1", formatted)
            self.assertEqual(config["approved_certificate_sha256"], PIN)
        for invalid in (PIN[:40], ":", "wrong"+PIN):
            with self.assertRaises(ValueError):
                normalize_pin(invalid)

    def test_copy_only_saved_pin_for_unchanged_gateway(self):
        vpn._write(self.folder, dict(self.before, pin=PIN))
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        with patch.object(GUI["Manager"], "refresh"), patch.object(root, "after"):
            app = GUI["Manager"](root)
        app.new_dialog("demo")
        w = app.dialog
        copy = next(widget for widget in descendants(w)
                    if isinstance(widget, tk.Button) and widget["text"] == "复制已存指纹")
        with patch.object(w, "clipboard_clear") as clear, patch.object(w, "clipboard_append") as append:
            copy.invoke()
            w.gateway_text.set("other.example.org:443")
            copy.invoke()
            clear.assert_called_once()
            append.assert_called_once_with(PIN.upper())
            self.assertEqual(copy["state"], "disabled")
        self.run_engine.assert_not_called()
        self.forget.assert_not_called()

    def test_profile_changed_during_recheck_is_never_overwritten(self):
        review = self.review()
        changed = dict(self.before, gateway="other.example.org")

        def replace(*args, **kwargs):
            vpn._write(self.folder, changed)
            return OK
        self.run_engine.side_effect = replace
        with self.assertRaises(ValueError):
            vpn.verify_and_save(review, PIN)
        self.assertEqual(vpn._read(self.folder), changed)
        self.forget.assert_not_called()

    def test_direct_confirmation_rechecks_displayed_pin_without_pasting(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        with patch.object(GUI["Manager"], "refresh"), patch.object(root, "after"):
            app = GUI["Manager"](root)
        ask = self.enterContext(patch.object(GUI["messagebox"], "askokcancel", side_effect=[False, True]))
        review = self.review()
        app.review_certificate(review)
        panel = next(w for w in root.winfo_children() if isinstance(w, tk.Toplevel))
        buttons = {w["text"]: w for w in descendants(panel) if isinstance(w, tk.Button)}
        self.assertIn("采用此指纹", buttons)
        direct = buttons["采用此指纹"]
        entry = next(w for w in descendants(panel) if isinstance(w, ttk.Entry))
        self.assertEqual(entry.get(), "")
        direct.invoke()
        self.assertEqual(ask.call_args.kwargs["default"], "cancel")
        self.assertIn("vpn.example.org:443", ask.call_args.args[1])
        self.assertIn(PIN.upper(), ask.call_args.args[1].replace("\n", ""))
        self.assertTrue(panel.winfo_exists())
        self.assertEqual(vpn._read(self.folder), self.before)
        self.forget.assert_not_called()
        self.run_engine.assert_called_once()
        self.run_engine.return_value = OK
        direct.invoke()
        kind, result, error = app.events.get(timeout=4)
        self.assertEqual(kind, "probe")
        self.assertIsNone(error)
        self.assertIn("已保存指纹", result)
        self.assertEqual(self.run_engine.call_count, 2)
        self.assertEqual(self.run_engine.call_args.args[0][1:], ["probe", "demo", PIN])
        self.assertEqual(vpn._read(self.folder), dict(self.before, pin=PIN, protocol="Legacy"))
        self.assertFalse(app.processes)

    def test_probe_and_connect_show_the_review_without_automatic_login(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.enterContext(patch.object(GUI["Manager"], "refresh"))
        info = self.enterContext(patch.object(GUI["messagebox"], "showinfo"))
        self.enterContext(patch.object(GUI["messagebox"], "showerror", side_effect=AssertionError))
        app = GUI["Manager"](root)

        def wait_until(condition):
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                root.update()
                if condition():
                    return
                time.sleep(.01)
            self.fail("Tk did not process the gateway event")

        def panel():
            return next((child for child in root.winfo_children() if isinstance(child, tk.Toplevel)
                         and child.title() == "核对网关证书"), None)

        def click(text):
            btn = next(w for w in descendants(panel()) if isinstance(w, tk.Button) and w["text"] == text)
            btn.invoke()

        app.check_gateway("demo")
        wait_until(panel)
        click("取消")
        self.assertFalse(app.creating)
        self.assertEqual(vpn._read(self.folder), self.before)
        self.forget.assert_not_called()
        app.pending = ["other"]
        app.action("demo", "Connect")
        wait_until(panel)
        self.assertFalse(app.pending)
        entry = next(w for w in descendants(panel()) if isinstance(w, ttk.Entry))
        submit = next(w for w in descendants(panel()) if isinstance(w, tk.Button) and w["text"] == "复检并保存")
        direct = next(w for w in descendants(panel()) if isinstance(w, tk.Button) and w["text"] == "采用此指纹")
        self.assertEqual(entry.get(), "")
        entry.insert(0, "f"*64)
        self.assertEqual(submit["state"], "disabled")
        self.assertEqual(direct["state"], "disabled")
        entry.delete(0, tk.END)
        self.assertEqual(direct["state"], "normal")
        entry.insert(0, PIN.upper())
        self.assertEqual(submit["state"], "normal")
        self.assertEqual(direct["state"], "disabled")
        self.run_engine.return_value = OK
        click("复检并保存")
        wait_until(lambda: info.called)
        self.assertEqual(vpn._read(self.folder)["pin"], PIN)
        self.assertEqual(self.run_engine.call_count, 3)
        self.assertFalse(app.processes)
        for timer in root.tk.call("after", "info"):
            root.after_cancel(timer)
