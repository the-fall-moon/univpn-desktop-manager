"""No live gateway, credentials or registry writes in tray tests."""
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile
import tkinter as tk
import unittest
from unittest.mock import patch

import vpn_native
import vpn_tray


def exercise_tray_messages():
    """Run the real Win32 window procedure while Tk owns the message loop."""
    with patch.object(sys, "argv", ["vpn-manager.pyw", "--native"]):
        ui = runpy.run_path(str(Path(__file__).with_name("vpn-manager.pyw")))
    root = tk.Tk()
    root.attributes("-alpha", 0)
    root.update()
    with tempfile.TemporaryDirectory() as folder, \
            patch.object(ui["Manager"], "refresh"), \
            patch.object(vpn_native, "profiles", return_value={}), \
            patch.object(vpn_native, "terminal") as launch, \
            patch.object(vpn_tray, "load_icon", return_value=1), \
            patch.object(vpn_tray, "destroy_icon"), \
            patch.object(vpn_tray, "notify", return_value=True) as notify, \
            patch.object(vpn_tray, "foreground"), \
            patch.object(vpn_tray, "popup", return_value=1) as menu, \
            patch.object(root, "focus_force"):
        manager = ui["Manager"](root)
        tray = manager.tray = vpn_tray.Tray(root, "unused", Path(folder) / "prefs.json", lambda: False)
        results = []
        # Legacy mouse events and version 4 notifications with the icon ID
        # in the high word. Include back-to-back menu notifications.
        steps = iter([(0x202,), (0x10203,), (0x10400,), (0x10401,), (0x10205, 0x1007b), ()])

        def step():
            messages = next(steps, None)
            if messages is None:
                root.quit()
                return
            if not messages:
                notify.reset_mock()
                vpn_tray.post(tray.hwnd, vpn_tray.TASKBAR_CREATED, 0, 0)
                ready = lambda: any(call.args[0] == 0 for call in notify.call_args_list)
            else:
                tray.run_choice("tray")
                if root.state() != "withdrawn":
                    root.quit()
                    return
                for event in messages:
                    vpn_tray.post(tray.hwnd, vpn_tray.CALLBACK, 0x120034, event)
                def ready():
                    return not tray.hidden and root.state() == "normal" and root.winfo_ismapped()

            def check():
                if ready():
                    results.append(messages)
                    root.after(10, step)
                else:
                    root.after(30, check)
            root.after(30, check)

        try:
            root.after(20, step)
            root.after(7000, root.quit)
            root.mainloop()
            if len(results) != 6:
                raise AssertionError(f"tray events completed: {results}")
            menu.assert_called_once()
            launch.assert_not_called()
        finally:
            tray.dispose()
            root.destroy()


class TrayMessageTests(unittest.TestCase):
    def test_window_messages_survive_tk_mainloop(self):
        # A regressed ctypes callback can terminate Python outright, so it
        # must be exercised in a separate process, not the test runner.
        result = subprocess.run([sys.executable, "-B", "-X", "utf8", __file__, "--tray-loop"],
                                capture_output=True, encoding="utf-8", errors="replace", timeout=15,
                                creationflags=subprocess.CREATE_NO_WINDOW)
        self.assertEqual(result.returncode, 0, result.stderr)


class TrayTests(unittest.TestCase):
    def setUp(self):
        self.root = tk.Tk()
        self.root.withdraw()
        self.addCleanup(self.root.destroy)
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.tray = object.__new__(vpn_tray.Tray)
        self.tray.root = self.root
        self.tray.hidden = False
        self.tray.dialog = None
        self.tray.busy = lambda: False
        self.tray.settings = root / "window.json"
        self.tray.ready = True

    def test_close_asks_and_cancel_does_not_exit(self):
        self.tray.close_window()
        dialog = self.tray.dialog
        self.assertTrue(dialog.winfo_exists())
        dialog.destroy()
        self.assertTrue(self.root.winfo_exists())
        self.assertEqual(self.tray.preference(), "ask")

    def test_remember_tray_and_restore(self):
        self.tray._save("tray")
        self.tray.close_window()
        self.assertTrue(self.tray.hidden)
        self.assertEqual(self.root.state(), "withdrawn")
        self.root.attributes("-alpha", 0)
        self.tray.show()
        self.root.update_idletasks()
        self.assertEqual(self.root.state(), "normal")
        self.assertFalse(self.tray.hidden)
        self.tray._save("ask")
        self.assertEqual(self.tray.preference(), "ask")

    def test_tray_unavailable_keeps_ui(self):
        with patch.object(self.tray, "_add"), patch.object(vpn_tray.messagebox,"showwarning") as warning:
            self.tray.ready = False
            self.tray.run_choice("tray")
            warning.assert_called_once()
            self.assertFalse(self.tray.hidden)

    def test_explicit_launch_order(self):
        self.assertEqual(vpn_native.initial_labs([]), [])
        self.assertEqual(vpn_native.initial_labs(["--labs"]), ["lab1", "lab2"])
        self.assertEqual(vpn_native.initial_labs(["--connect", "lab2", "lab1", "lab2"]), ["lab2", "lab1"])
        self.assertEqual(vpn_native.initial_labs(["--connect", "..\\other"]), [])

    def test_already_elevated_does_not_request_uac(self):
        with patch.object(vpn_native.sys,"frozen",True,create=True), \
                patch.object(vpn_native.ctypes.windll.shell32,"IsUserAnAdmin",return_value=1), \
                patch.object(vpn_native.ctypes,"WinDLL") as lib:
            vpn_native.elevate_manager()
            lib.assert_not_called()


if __name__ == "__main__":
    if sys.argv[1:] == ["--tray-loop"]:
        exercise_tray_messages()
    else:
        unittest.main()
