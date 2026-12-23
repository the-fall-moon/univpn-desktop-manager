import json
import runpy
import tkinter as tk
import unittest
from unittest.mock import patch

import vpn_backend as vpn


ui = runpy.run_path(str(vpn.ROOT / "vpn-manager.pyw"))
Manager = ui["Manager"]


class ConnectionActions(unittest.TestCase):
    def setUp(self):
        root = tk.Tk()
        root.withdraw()
        self.addCleanup(root.destroy)
        row = dict(gateway="gateway.test:443", targets=["192.0.2.0/24"], client="10.0.0.2")
        with patch.object(vpn, "profiles", return_value={"example": row}), patch.object(Manager, "refresh"):
            self.manager = Manager(root)
        self.launch = self.enterContext(patch.object(vpn, "terminal"))
        self.confirm = self.enterContext(patch.object(ui["messagebox"], "askokcancel", return_value=True))

    def render(self, routed=True, **changes):
        state = dict(state="authenticated", engine_alive=True, authenticated=True,
                     tunnel_started=True, data_plane_ready=False)
        state.update(changes)
        routes = [dict(InterfaceAlias="univpn-example", DestinationPrefix="192.0.2.0/24")]
        with patch.object(vpn, "run", side_effect=["univpn-example-vpn-1", json.dumps(state)]), \
                patch.object(vpn, "windows_routes", return_value=routes if routed else []):
            self.manager.states = vpn.status(self.manager.rows)
        self.manager.render()
        return next(widget for frame in self.manager.left.winfo_children()
                    for widget in frame.winfo_children()
                    if isinstance(widget, tk.Button) and widget["text"] in ("连接", "重新连接", "检查路由"))

    def test_reload_only_after_confirmation(self):
        button = self.render()
        self.assertEqual(self.manager.state("example"), "已登录")
        self.assertEqual(button["text"], "重新连接")
        self.confirm.return_value = False
        button.invoke()
        self.launch.assert_not_called()
        self.confirm.return_value = True
        button.invoke()
        self.launch.assert_called_once_with("example", "ReloadTunnel")
        self.manager.action("example", "ReloadTunnel")
        self.launch.assert_called_once()

    def test_missing_route_does_not_restart(self):
        button = self.render(routed=False, data_plane_ready=True)
        self.assertEqual(button["text"], "检查路由")
        button.invoke()
        self.confirm.assert_not_called()
        self.launch.assert_called_once_with("example", "CheckRoutes")

    def test_connected_cannot_restart(self):
        self.render(data_plane_ready=True).invoke()
        self.launch.assert_not_called()

    def test_pending_sms_resumes_without_stop(self):
        self.render(state="awaiting_sms", authenticated=False, tunnel_started=False).invoke()
        self.confirm.assert_not_called()
        self.launch.assert_called_once_with("example", "Connect")

    def test_failed_login_keeps_explicit_retry(self):
        self.render(state="failed", authenticated=False, tunnel_started=False, requires_restart=True).invoke()
        self.confirm.assert_called_once()
        self.launch.assert_called_once_with("example", "Reconnect")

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
        self.render(data_plane_ready=True)
        toggle = next(widget for frame in self.manager.left.winfo_children()
                      for widget in frame.winfo_children() if isinstance(widget, tk.Checkbutton))
        with patch.object(ui["proxy"], "set_enabled") as save, patch.object(self.manager, "refresh") as refresh:
            toggle.invoke()
            save.assert_called_once_with("example", False)
            refresh.assert_called_once()
        self.launch.assert_not_called()
