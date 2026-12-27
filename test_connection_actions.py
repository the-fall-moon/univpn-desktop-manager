from pathlib import Path
import runpy
import tkinter as tk
import unittest
from unittest.mock import patch

import vpn_native as vpn


ui = runpy.run_path(str(Path(__file__).with_name("vpn-manager.pyw")))
Manager = ui["Manager"]


class ConnectionActions(unittest.TestCase):
    def setUp(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        self.phases = set()
        self.enterContext(patch.object(vpn, "_event", side_effect=lambda row, phase: phase in self.phases))
        self.enterContext(patch.object(ui["proxy"], "enabled", return_value=True))
        row = dict(gateway="gateway.test:443", targets=["192.0.2.0/24"], client="10.0.0.2", protocol="V1")
        with patch.object(vpn, "profiles", return_value={"example": row}), patch.object(Manager, "refresh"):
            self.manager = Manager(root)
        self.launch = self.enterContext(patch.object(vpn, "terminal"))
        self.confirm = self.enterContext(patch.object(ui["messagebox"], "askokcancel", return_value=True))

    def render(self, *phases, control=None):
        self.phases = set(phases)
        self.manager.states = vpn.status(self.manager.rows)
        self.manager.render()
        captions = (control,) if control else ("连接", "检查路由")
        return next(widget for frame in self.manager.left.winfo_children()
                    for widget in frame.winfo_children()
                    if isinstance(widget, tk.Button) and widget["text"] in captions)

    def test_stop_only_after_confirmation(self):
        button = self.render("live", "logged", "ready", control="停止")
        self.manager.pending = ["second"]
        self.confirm.return_value = False
        button.invoke()
        self.launch.assert_not_called()
        self.assertEqual(self.manager.pending, ["second"])
        self.confirm.return_value = True
        button.invoke()
        self.launch.assert_called_once_with("example", "Stop")
        self.assertFalse(self.manager.pending)

    def test_missing_route_does_not_restart(self):
        button = self.render("live", "logged")
        self.assertEqual(button["text"], "检查路由")
        button.invoke()
        self.confirm.assert_not_called()
        self.launch.assert_called_once_with("example", "CheckRoutes")

    def test_connected_cannot_restart(self):
        self.render("live", "logged", "ready").invoke()
        self.launch.assert_not_called()

    def test_pending_sms_does_not_start_a_second_login(self):
        self.render("live", "otp").invoke()
        self.assertEqual(self.manager.state("example"), "等待验证码")
        self.confirm.assert_not_called()
        self.launch.assert_not_called()

    def test_offline_only_connects_on_explicit_action(self):
        button = self.render()
        self.launch.assert_not_called()
        button.invoke()
        self.manager.action("example", "Connect")
        self.launch.assert_called_once_with("example", "Connect")

    def test_periodic_refresh_waits_one_minute_and_replaces_previous_timer(self):
        manager = self.manager
        data = (manager.rows, {"example": "已连接"}, "", manager.revision)
        manager.timer = "previous"
        with patch.object(manager.root, "after_cancel") as cancel, patch.object(manager.root, "after") as after:
            manager.events.put(("refresh", data, None))
            manager.poll()
            cancel.assert_called_once_with("previous")
            after.assert_any_call(60_000, manager.refresh)

    def test_proxy_toggle_refreshes_without_starting_a_connection(self):
        self.render("live", "logged", "ready")
        toggle = next(widget for frame in self.manager.left.winfo_children()
                      for widget in frame.winfo_children() if isinstance(widget, tk.Checkbutton))
        with patch.object(ui["proxy"], "set_enabled") as save, patch.object(self.manager, "refresh") as refresh:
            toggle.invoke()
            save.assert_called_once_with("example", False)
            refresh.assert_called_once()
        self.launch.assert_not_called()
