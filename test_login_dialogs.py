"""Exercise Tk and the private login channel without touching real accounts."""
import io
from pathlib import Path
import runpy
import subprocess
from tempfile import TemporaryDirectory
import tkinter as tk
from tkinter import ttk
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

import vpn_native as vpn

UI = runpy.run_path(str(Path(__file__).with_name("vpn-manager.pyw")))
ROW = dict(name="example", gateway="vpn.example.org", port=443, id="1"*32, pin="",
           protocol="V1", client="10.0.0.2", targets=["192.0.2.7/32"])


def walk(widget):
    for child in widget.winfo_children():
        yield child
        yield from walk(child)


class LoginDialogs(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.attributes("-alpha", 0)
        self.addCleanup(self.root.destroy)
        self.enterContext(patch.object(vpn, "profiles", return_value={"example": ROW}))
        self.enterContext(patch.object(vpn, "_event", return_value=False))
        self.enterContext(patch.object(UI["Manager"], "refresh"))
        self.enterContext(patch.object(self.root, "after"))
        self.app = UI["Manager"](self.root)
        self.root.geometry("930x644+75+36")
        self.root.update_idletasks()

    def assert_centered(self, panel):
        panel.update_idletasks()
        for axis, size in (("x", "width"), ("y", "height")):
            def center(w):
                return getattr(w, "winfo_root"+axis)() + getattr(w, "winfo_"+size)()/2
            self.assertLessEqual(abs(center(panel)-center(self.root)), 1)

    def test_settings_follows_parent(self):
        with patch.object(vpn, "profile_dir"), patch.object(vpn, "vault_target"), \
                patch.object(UI["vault"], "read", return_value=None):
            for pos in ("+42+36", "+175+98"):
                self.root.geometry(pos)
                self.root.update_idletasks()
                self.app.login_settings("example")
                panel = next(w for w in self.root.winfo_children() if isinstance(w, tk.Toplevel))
                self.assert_centered(panel)
                panel.destroy()

    def test_connection_dialog_follows_parent(self):
        with TemporaryDirectory() as folder, patch.object(vpn, "PRIVATE", Path(folder)):
            for pos in ("+42+36", "+175+98"):
                self.root.geometry(pos)
                self.root.update_idletasks()
                self.app.add.invoke()
                self.assert_centered(self.app.dialog)
                self.assertIs(self.root.grab_current(), self.app.dialog)
                self.app.dialog.destroy()

            # The fingerprint copy button makes the edit dialog wider.
            self.app.rows["example"] = dict(ROW, pin="a" * 64)
            self.app.new_dialog("example")
            self.assert_centered(self.app.dialog)

    def test_credentials_and_sms_windows(self):
        for kind, values, packet, caption in (
                ("credentials", ("用", " a b "), b"\x00\x03"+ "用".encode() + b"\x00\x05 a b ", "登录"),
                ("sms", ("001122",), b"\x00\x06001122", "验证")):
            pipe = io.BytesIO()
            request = vpn.LoginRequest(kind, ROW, pipe)
            self.app.show_login(request)
            panel = self.app.login_dialog[1]
            self.assert_centered(panel)
            fields = [w for w in walk(panel) if isinstance(w, ttk.Entry)]
            submit = next(w for w in walk(panel) if isinstance(w, tk.Button) and w["text"] == caption)
            self.assertEqual(len(fields), len(values))
            self.assertTrue(fields[-1]["show"])
            submit.invoke()
            self.assertFalse(request.done)
            for entry, value in zip(fields, values):
                entry.insert(0, value)
            submit.invoke()
            self.assertIsNone(self.app.login_dialog)
            request.reply(*values)
            self.assertEqual(pipe.getvalue(), packet)

    def test_cancel_stops_sequence_without_login(self):
        self.app.pending = ["next"]
        pipe = io.BytesIO()
        self.app.show_login(vpn.LoginRequest("sms", ROW, pipe))
        window = self.app.login_dialog[1]
        next(w for w in walk(window) if isinstance(w, tk.Button) and w["text"] == "取消").invoke()
        self.assertEqual(pipe.getvalue(), b"\x00\x00")
        self.assertFalse(self.app.pending)
        self.assertIsNone(self.app.login_dialog)

    def test_deadline_closes_input_and_displays_error_once(self):
        prompt = vpn.LoginRequest("sms", ROW, io.BytesIO())
        self.app.show_login(prompt)
        failed = SimpleNamespace(prompt=None, mode="Connect", poll=lambda: 20,
                                 error="短信验证码已超时", cancelled=False)
        self.app.processes["example"] = failed
        with patch.object(UI["messagebox"], "showerror") as show:
            self.app.poll()
            self.app.poll()
        self.assertIsNone(self.app.login_dialog)
        show.assert_called_once_with("example · 连接失败", failed.error, parent=self.root)

    def test_parallel_requests_remain_bound_to_their_windows(self):
        first = vpn.LoginRequest("credentials", ROW, io.BytesIO())
        second = vpn.LoginRequest("sms", dict(ROW, name="another"), io.BytesIO())
        self.app.processes = {"example": SimpleNamespace(prompt=first), "another": SimpleNamespace(prompt=second)}
        self.app.poll_login()
        self.assertIs(self.app.login_dialog[0], first)
        first.reply()
        self.app.poll_login()
        self.assertIs(self.app.login_dialog[0], second)
        self.assertEqual(second.pipe.getvalue(), b"")
        self.app.dismiss_login()


class LoginChannel(unittest.TestCase):
    def test_hidden_process_and_profile_binding(self):
        for saved in (True, False):
            sent = []
            def on_write(data):
                sent.append(bytes(data))
                return len(data)
            out = Mock(write=on_write)
            def next_message(_):
                if not saved and not sent:
                    return ("credentials "+vpn._vault_target(ROW)+"\n").encode()
                if len(sent) == int(not saved):
                    return ("sms "+vpn._vault_target(ROW)+"\n").encode()
                return b"ready\n"
            def answer(_, request):
                if request:
                    request.reply(*(("test", "mock") if request.kind == "credentials" else ("0123",)))
            fake = Mock(stdin=out)
            fake.stdout.readline.side_effect = next_message
            op = type("Operation", (), {"prompt": property(fset=answer)})()
            with patch.object(vpn.subprocess, "Popen", return_value=fake) as popen:
                vpn._launch(ROW, op)
            self.assertEqual(popen.call_args.args[0], [str(vpn.ENGINE), "connect-ui", "example"])
            self.assertEqual(popen.call_args.kwargs["creationflags"], subprocess.CREATE_NO_WINDOW)
            self.assertEqual(popen.call_args.kwargs["stdin"], subprocess.PIPE)
            self.assertEqual(sent, ([] if saved else [b"\x00\x04test\x00\x04mock"])+[b"\x00\x040123"])

    def test_foreign_challenge_never_receives_input(self):
        child = Mock(stdout=io.BytesIO(b"sms other-lab\n"))
        with patch.object(vpn.subprocess, "Popen", return_value=child), self.assertRaises(RuntimeError):
            vpn._launch(ROW, SimpleNamespace(prompt=None))
        child.stdin.write.assert_not_called()

    def test_failure_uses_diagnostic_only(self):
        for code, expected in ((22, "验证"), (20, "超时"), (31, "指纹")):
            child = Mock(stdout=io.BytesIO(b"ignored-private-text\nUniVPN: example diagnostic\n"))
            child.wait.return_value = code
            with patch.object(vpn.subprocess, "Popen", return_value=child), self.assertRaises(RuntimeError) as failure:
                vpn._launch(ROW, SimpleNamespace(prompt=None))
            self.assertIn(expected, str(failure.exception))
            self.assertIn("example diagnostic", str(failure.exception))
            self.assertNotIn("ignored-private", str(failure.exception))
