"""Native Windows notification-area support on Tk's UI thread."""
import ctypes as c
from ctypes import wintypes as w
import json
import os
from pathlib import Path
import tempfile
import tkinter as tk
from tkinter import messagebox, ttk

user = c.WinDLL("user32", use_last_error=True)
shell = c.WinDLL("shell32", use_last_error=True)
kernel = c.WinDLL("kernel32", use_last_error=True)
WNDPROC = c.WINFUNCTYPE(c.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
CALLBACK = 0x8000 + 71
TASKBAR_CREATED = user.RegisterWindowMessageW("TaskbarCreated")
OPTIONS = {"ask": "每次询问", "tray": "最小化到托盘", "exit": "退出管理器"}


class WindowClass(c.Structure):
    _fields_ = [("style", w.UINT), ("proc", WNDPROC), ("classExtra", c.c_int), ("extra", c.c_int),
                ("instance", w.HINSTANCE), ("icon", w.HICON), ("cursor", w.HANDLE),
                ("brush", w.HBRUSH), ("menu", w.LPCWSTR), ("name", w.LPCWSTR)]


class NotifyIcon(c.Structure):
    _fields_ = [("size", w.DWORD), ("window", w.HWND), ("id", w.UINT),
                ("flags", w.UINT), ("callback", w.UINT), ("icon", w.HICON),
                ("tip", w.WCHAR * 128), ("state", w.DWORD), ("mask", w.DWORD),
                ("info", w.WCHAR * 256), ("version", w.UINT), ("title", w.WCHAR * 64),
                ("infoFlags", w.DWORD), ("guid", c.c_byte * 16), ("balloon", w.HICON)]


def api(dll, name, result, *params):
    fn = getattr(dll, name)
    fn.restype, fn.argtypes = result, params
    return fn


module = api(kernel, "GetModuleHandleW", w.HMODULE, w.LPCWSTR)
register = api(user, "RegisterClassW", w.ATOM, c.POINTER(WindowClass))
unregister = api(user, "UnregisterClassW", w.BOOL, w.LPCWSTR, w.HINSTANCE)
create = api(user, "CreateWindowExW", w.HWND, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD,
             c.c_int, c.c_int, c.c_int, c.c_int, w.HWND, w.HMENU, w.HINSTANCE, w.LPVOID)
destroy = api(user, "DestroyWindow", w.BOOL, w.HWND)
default_proc = api(user, "DefWindowProcW", c.c_ssize_t, w.HWND, w.UINT, w.WPARAM, w.LPARAM)
load_icon = api(user, "LoadImageW", w.HICON, w.HINSTANCE, w.LPCWSTR, w.UINT, c.c_int, c.c_int, w.UINT)
destroy_icon = api(user, "DestroyIcon", w.BOOL, w.HICON)
notify = api(shell, "Shell_NotifyIconW", w.BOOL, w.DWORD, c.POINTER(NotifyIcon))
allow_message = api(user, "ChangeWindowMessageFilterEx", w.BOOL, w.HWND, w.UINT, w.DWORD, w.LPVOID)
make_menu = api(user, "CreatePopupMenu", w.HMENU)
append_menu = api(user, "AppendMenuW", w.BOOL, w.HMENU, w.UINT, c.c_size_t, w.LPCWSTR)
popup = api(user, "TrackPopupMenu", w.UINT, w.HMENU, w.UINT, c.c_int, c.c_int, c.c_int, w.HWND, w.LPVOID)
destroy_menu = api(user, "DestroyMenu", w.BOOL, w.HMENU)
foreground = api(user, "SetForegroundWindow", w.BOOL, w.HWND)
post = api(user, "PostMessageW", w.BOOL, w.HWND, w.UINT, w.WPARAM, w.LPARAM)


class Tray:
    def __init__(self, root, icon, settings, busy):
        self.root, self.settings, self.busy = root, Path(settings), busy
        self.dialog = None
        self.hidden = False
        self.ready = False
        self._pending = {}
        self.classname = "UniVPNDesktop2.Tray." + str(os.getpid())
        self.cls = WindowClass(proc=WNDPROC(self._dispatch), instance=module(None), name=self.classname)
        if not register(c.byref(self.cls)):
            raise c.WinError(c.get_last_error())
        self.hwnd = create(0, self.classname, "", 0, 0, 0, 0, 0, None, None, self.cls.instance, None)
        if not self.hwnd:
            unregister(self.classname, self.cls.instance)
            raise c.WinError(c.get_last_error())
        size = user.GetSystemMetrics(49)
        hicon = load_icon(None, str(icon), 1, size, size, 0x10)
        self.info = NotifyIcon(size=c.sizeof(NotifyIcon), window=self.hwnd, id=1, flags=0x87,
                               callback=CALLBACK, icon=hicon, tip="UniVPN Desktop 2", version=4)
        # The elevated window only accepts display requests from Explorer.
        # A notification callback can never start a VPN or change settings.
        for message in (CALLBACK, TASKBAR_CREATED):
            allow_message(self.hwnd, message, 1, None)
        self._add()
        root.protocol("WM_DELETE_WINDOW", self.close_window)

    def _dispatch(self, hwnd, msg, wp, lp):
        # Windows can invoke this ctypes callback while _tkinter is inside
        # Tcl_DoOneEvent. Re-entering Tk here (even after_idle) can abort
        # Python. Record only the action, coalescing duplicate shell events.
        if msg == CALLBACK:
            event = lp & 0xffff
            if event in (0x202, 0x203, 0x400, 0x401):
                self._pending[self.show] = None
            elif event in (0x205, 0x7b):
                self._pending[self.menu] = None
            return 0
        if msg == TASKBAR_CREATED:
            self._pending[self._add] = None
            return 0
        return default_proc(hwnd, msg, wp, lp)

    def process_pending(self):
        """Called from the manager's existing Tk timer, outside WNDPROC."""
        if self._pending:
            actions, self._pending = self._pending, {}
            for action in actions:
                self.root.after_idle(action)

    def _add(self):
        self.ready = bool(self.info.icon and notify(0, c.byref(self.info)))
        if self.ready:
            notify(4, c.byref(self.info))
        elif self.hidden:
            self.show()

    def update(self, states):
        online = [name for name, state in states.items() if state == "已连接"]
        self.info.tip = ("UniVPN Desktop 2 · " + ("、".join(online) if online else "无活动连接"))[:127]
        if self.ready and not notify(1, c.byref(self.info)):
            self._add()

    def preference(self):
        try:
            choice = json.loads(self.settings.read_text("utf8"))["on_close"]
            return choice if choice in OPTIONS else "ask"
        except (OSError, ValueError, KeyError, TypeError):
            return "ask"

    def _save(self, choice):
        try:
            self.settings.parent.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(dir=self.settings.parent, delete=False) as f:
                path = Path(f.name)
                f.write(json.dumps({"on_close":choice}).encode())
            try:
                path.replace(self.settings)
            finally:
                path.unlink(missing_ok=True)
        except OSError as exc:
            messagebox.showerror("无法保存关闭偏好", str(exc), parent=self.root)

    def show(self):
        self.hidden = False
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def menu(self):
        menu = make_menu()
        try:
            append_menu(menu, 0, 1, "打开管理器")
            append_menu(menu, 0, 2, "关闭窗口时…")
            append_menu(menu, 0x800, 0, None)
            append_menu(menu, 0, 3, "退出管理器（保留连接）")
            x, y = self.root.winfo_pointerxy()
            foreground(self.hwnd)
            selected = popup(menu, 0x102, x, y, 0, self.hwnd, None)
            post(self.hwnd, 0, 0, 0)
        finally:
            destroy_menu(menu)
        if selected == 1:
            self.show()
        elif selected == 2:
            self.show()
            self.choose(settings=True)
        elif selected == 3 and not self.busy():
            self.root.destroy()

    def run_choice(self, action):
        if action == "exit":
            self.root.destroy()
        elif action == "tray":
            # Never strand the application if Explorer couldn't add the icon.
            if not self.ready:
                self._add()
            if not self.ready:
                messagebox.showwarning("无法最小化", "Windows 通知区域暂不可用，已保留窗口。", parent=self.root)
                return
            self.hidden = True
            self.root.withdraw()

    def close_window(self):
        if self.busy():
            return
        choice = self.preference()
        if choice == "ask":
            self.choose()
        else:
            self.run_choice(choice)

    def choose(self, settings=False):
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        w = self.dialog = tk.Toplevel(self.root)
        w.title("关闭窗口时" if settings else "关闭 UniVPN Desktop 2")
        w.transient(self.root)
        w.resizable(False, False)
        w.configure(bg="white")
        box = tk.Frame(w, bg="white", padx=24, pady=20)
        box.pack()
        tk.Label(box, text="关闭窗口时的默认操作" if settings else "是否保留托盘图标？",
                 font=("Microsoft YaHei UI", 13, "bold"), fg="#192c48", bg="white").pack(anchor="w")
        tk.Label(box, text="两种操作都会保留已连接的 VPN。要断开，请先点击「停止」。",
                 bg="white", fg="#586d84").pack(anchor="w", pady=(8,14))
        row = tk.Frame(box, bg="white")
        buttons = tk.Frame(box, bg="white")
        row.pack(fill="x")
        buttons.pack(fill="x", pady=(14,0))
        if settings:
            choice = tk.StringVar(value=self.preference())
            for key, text in OPTIONS.items():
                tk.Radiobutton(row, text=text, value=key, variable=choice, bg="white").pack(anchor="w")
            def save():
                self._save(choice.get())
                w.destroy()
            ttk.Button(buttons, text="保存", command=save).pack(side="left")
        else:
            remember = tk.BooleanVar()
            tk.Checkbutton(row, text="记住我的选择", bg="white", variable=remember).pack(anchor="w")
            def decide(action):
                if remember.get():
                    self._save(action)
                w.destroy()
                self.run_choice(action)
            ttk.Button(buttons, text="最小化到托盘", command=lambda: decide("tray")).pack(side="left")
            ttk.Button(buttons, text="退出管理器", command=lambda: decide("exit")).pack(side="left", padx=12)
        ttk.Button(buttons, text="取消", command=w.destroy).pack(side="right")
        w.bind("<Escape>", lambda event: w.destroy())
        w.update_idletasks()
        x = self.root.winfo_rootx() + (self.root.winfo_width() - w.winfo_reqwidth()) // 2
        y = self.root.winfo_rooty() + (self.root.winfo_height() - w.winfo_reqheight()) // 2
        w.geometry(f"+{max(0,x)}+{max(0,y)}")
        w.grab_set()

    def dispose(self):
        if self.ready:
            notify(2, c.byref(self.info))
            self.ready = False
        if self.info.icon:
            destroy_icon(self.info.icon)
        destroy(self.hwnd)
        unregister(self.classname, self.cls.instance)
