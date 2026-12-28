import ctypes
from datetime import datetime
import queue
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import vpn_credentials as vault
import vpn_native as vpn
import vpn_proxy as proxy
from vpn_tray import Tray

TITLE = "UniVPN Desktop 2 · 连接管理"
BLUE = "#3264ce"
INK = "#192c48"
MUTED = "#586d84"
PALE = "#eff4fb"
WHITE = "#ffffff"
FONT = "Microsoft YaHei UI"


def label(parent, text="", size=10, color=INK, bold=False, **options):
    return tk.Label(parent, text=text, font=(FONT, size, "bold" if bold else "normal"),
                    fg=color, bg=parent["bg"], anchor="w", **options)


def button(parent, text, command, primary=False):
    return tk.Button(parent, text=text, command=command, relief="flat", bd=0,
                     bg=BLUE if primary else PALE, fg=WHITE if primary else INK,
                     activebackground="#dae7ff", cursor="hand2", padx=15, pady=7,
                     font=(FONT, 10))


def center_dialog(window, parent, focus):
    """Lay out the withdrawn dialog before mapping it over its owner."""
    window.update_idletasks()
    # Geometry positions the outer frame. Using the client origin here
    # would add the Windows title bar height a second time.
    x = parent.winfo_x() + (parent.winfo_width() - window.winfo_reqwidth()) // 2
    y = parent.winfo_y() + (parent.winfo_height() - window.winfo_reqheight()) // 2
    window.geometry(f"+{x}+{y}")
    window.deiconify()
    window.lift()
    window.grab_set()
    focus.focus_set()


class Manager:
    def __init__(self, root):
        self.root = root
        root.title(TITLE)
        # Reserve room for three target rows and the per-profile proxy switch.
        height = 644 + round(320 * max(0, root.winfo_fpixels("1i") / 96 - 1))
        root.geometry(f"930x{height}")
        root.minsize(870, height)
        root.configure(bg=WHITE)
        root.option_add("*Font", (FONT, 10))
        self.rows = vpn.profiles()
        self.states = {}
        self.proxy_error = ""
        self.active = next(iter(self.rows), None)
        self.processes = {}
        self.events = queue.Queue()
        self.loading = False
        self.creating = False
        self.revision = 0
        self.dialog = None
        self.pending = []
        self.tray = None
        self.login_dialog = None

        head = tk.Frame(root, bg="#254c97", padx=24, pady=13)
        head.pack(fill="x")
        label(head, "UniVPN Desktop 2", 19, WHITE, True).pack(side="left")
        label(head, "连接管理", 12, "#dce7ff").pack(side="left", padx=18)
        root.bind("<Control-i>", lambda _event: self.import_old())
        self.close_settings = button(head, "关闭偏好", lambda: self.tray.choose(settings=True))
        self.close_settings.pack(side="right")
        bar = tk.Frame(root, bg=PALE, padx=18, pady=7)
        bar.pack(side="bottom", fill="x")
        self.footer = label(bar, "读取本机状态…", 9, MUTED)
        self.footer.pack(side="left", fill="x", expand=True)
        self.reload = button(bar, "刷新", self.refresh)
        self.reload.pack(side="right")
        body = tk.Frame(root, bg=WHITE)
        body.pack(fill="both", expand=True)
        self.left = tk.Frame(body, bg=WHITE, padx=24, pady=20)
        self.left.pack(side="left", fill="both", expand=True)
        tk.Frame(body, bg="#dbe3ee", width=1).pack(side="left", fill="y")
        right = tk.Frame(body, bg=WHITE, padx=18, pady=20, width=395)
        right.pack(side="right", fill="both")
        right.pack_propagate(False)
        top = tk.Frame(right, bg=WHITE)
        top.pack(fill="x", pady=(0, 14))
        label(top, "VPN 连接", 14, bold=True).pack(side="left")
        self.add = button(top, "＋ 新建连接", self.new_dialog)
        self.add.pack(side="right")
        label(right, "搜索实例、网关或目标 IP", 9, MUTED).pack(anchor="w")
        self.search = tk.StringVar()
        ttk.Entry(right, textvariable=self.search).pack(fill="x", pady=(4, 12))
        self.search.trace_add("write", lambda *_: self.render())
        style = ttk.Style(root)
        style.theme_use("clam")
        style.configure("Treeview", font=(FONT, 10), rowheight=40, background=WHITE,
                        fieldbackground=WHITE, borderwidth=0)
        style.map("Treeview", background=[("selected", "#e0ebff")], foreground=[("selected", INK)])
        style.configure("Treeview.Heading", font=(FONT, 9), foreground=MUTED, background=PALE)
        frame = tk.Frame(right, bg=WHITE)
        frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(frame, columns=("name", "target", "state"), show="headings", selectmode="browse")
        for key, title, width in (("name", "实例", 65), ("target", "目标 IP / 网段", 165), ("state", "状态", 85)):
            self.tree.heading(key, text=title, anchor="w")
            self.tree.column(key, width=width, anchor="w")
        scroll = ttk.Scrollbar(frame, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.select)
        self.render()
        self.refresh()
        root.after(180, self.poll)
        requested = vpn.initial_labs([arg for arg in sys.argv[1:] if arg != "--elevated"])
        if requested:
            root.after(350, lambda: self.connect_labs(requested))

    def state(self, name):
        if name in self.processes:
            if self.processes[name].mode == "Connect":
                return "等待验证码" if vpn.state(self.rows[name]) == "等待验证码" else "登录中"
            return "操作进行中"
        if "error" in self.rows[name]:
            return "配置异常"
        return self.states.get(name, "读取中")

    def render(self):
        query = self.search.get().strip().casefold()
        names = [n for n, row in self.rows.items() if query in
                 " ".join([n, row.get("gateway", ""), *row.get("targets", [])]).casefold()]
        for n in self.tree.get_children():
            if n not in names:
                self.tree.delete(n)
        for i, n in enumerate(names):
            targets = self.rows[n].get("targets", [])
            summary = targets[0] if targets else "—"
            if len(targets) > 1:
                summary += f" 等 {len(targets)} 项"
            vals = (n, summary, self.state(n))
            if self.tree.exists(n):
                self.tree.item(n, values=vals)
            else:
                self.tree.insert("", i, iid=n, values=vals)
        if self.active not in names:
            self.active = next(iter(names), None)
        if self.active and self.tree.selection() != (self.active,):
            self.tree.selection_set(self.active)
        self.detail()

    def select(self, _event):
        selection = self.tree.selection()
        if selection and selection[0] != self.active:
            self.active = selection[0]
            self.detail()

    def detail(self):
        for widget in self.left.winfo_children():
            widget.destroy()
        name = self.active
        if not name:
            label(self.left, "没有匹配的连接" if self.rows else "尚无 VPN 连接", 16, bold=True).pack(anchor="w")
            if not self.rows:
                label(self.left, "选择「新建连接」添加网关。\n按 Ctrl+I 可以从旧版安装目录导入连接。", 10, MUTED,
                      justify="left").pack(anchor="w", pady=12)
            return
        row = self.rows[name]
        label(self.left, "连接详情", 10, MUTED).pack(anchor="w")
        title = tk.Frame(self.left, bg=WHITE)
        title.pack(fill="x", pady=(2, 12))
        label(title, name, 24, bold=True).pack(side="left")
        state = self.state(name)
        login = "已登录" if state == "待配路由" else state
        label(title, "●  " + login, 11, "#187556" if login in ("已登录", "已连接") else MUTED).pack(side="left", padx=16)
        if "error" in row:
            label(self.left, row["error"], wraplength=330).pack(anchor="w")
            return
        settings = button(title, "登录设置", lambda: self.login_settings(name))
        settings.pack(side="right")
        if self.creating or name in self.processes:
            settings.config(state="disabled")
        targets = tk.Frame(self.left, bg=PALE, padx=14, pady=8)
        targets.pack(fill="x")
        label(targets, "目标 IP / 网段", 9, MUTED).pack(anchor="w")
        target_text = tk.Text(targets, height=min(3, len(row["targets"])), width=12, wrap="none",
                              bg=PALE, fg=INK, font=("Consolas", 14, "bold"), relief="flat", bd=0)
        target_text.insert("1.0", "\n".join(row["targets"]))
        target_text.configure(state="disabled")
        target_text.pack(fill="x")
        bypass = tk.Frame(self.left, bg=WHITE)
        bypass.pack(fill="x", pady=(8, 0))
        automatic = tk.BooleanVar(value=proxy.enabled(name))
        toggle = tk.Checkbutton(bypass, text="自动绕过系统代理", variable=automatic,
                                command=lambda: self.toggle_proxy(name, automatic.get()),
                                bg=WHITE, activebackground=WHITE, fg=INK, font=(FONT, 10))
        toggle.pack(side="left")
        if self.creating or name in self.processes:
            toggle.config(state="disabled")
        if automatic.get():
            hint = "已覆盖目标网段" if state == "已连接" else "连接就绪后生效"
            label(bypass, "同步失败" if self.proxy_error else hint, 9, MUTED).pack(side="left", padx=8)
        fields = tk.Frame(self.left, bg=WHITE)
        fields.pack(fill="x", pady=6)
        forwarding = {"已连接": "就绪", "待配路由": "缺少 Windows 路由"}
        protocols = {"Auto": "连接前自动检查", "V1": "UniVPN v1 · 支持短信",
                     "Legacy": "Legacy · 短信验证（预览）"}
        details = [("VPN 网关", row["gateway"]), ("本机转发", forwarding.get(state, "未就绪")),
                   ("本机隧道 IP", row["client"]), ("Windows 网卡", "UV2-" + name),
                   ("协议", protocols[row["protocol"]])]
        for i, (key, value) in enumerate(details):
            label(fields, key, 10, MUTED).grid(row=i, column=0, sticky="w", pady=4, padx=(0, 16))
            label(fields, value, 10).grid(row=i, column=1, sticky="w")
        actions = tk.Frame(self.left, bg=WHITE)
        actions.pack(fill="x", pady=4)
        caption, mode = ("检查路由", "CheckRoutes") if state == "待配路由" else ("连接", "Connect")
        connect = button(actions, caption, lambda: self.action(name, mode), True)
        stop = button(actions, "停止", lambda: self.action(name, "Stop"))
        connect.pack(side="left")
        stop.pack(side="left", padx=8)
        edit = button(actions, "编辑", lambda: self.new_dialog(name))
        edit.pack(side="left")
        delete = button(actions, "删除", lambda: self.delete(name))
        delete.config(fg="#993c38")
        delete.pack(side="left", padx=8)
        check = button(actions, "检查网关", lambda: self.check_gateway(name))
        check.pack(side="left")
        if self.creating or name in self.processes:
            for control in (check, edit, delete):
                control.config(state="disabled")
        if self.creating or state in ("等待验证码", "登录中", "状态未知", "已连接", "操作进行中", "读取中"):
            connect.config(state="disabled")
        if (self.creating or state in ("未连接", "操作进行中", "读取中", "状态未知")
                or (name in self.processes and not vpn._event(row, "live"))):
            stop.config(state="disabled")

    def import_old(self):
        if self.creating or self.processes:
            return
        path = filedialog.askdirectory(title="选择旧版安装目录或 full\\univpn\\private", parent=self.root)
        if not path or not messagebox.askokcancel(
                "导入旧版", "将复制连接、代理开关及当前用户已经保存的登录凭据。\n"
                "不会导入 WireGuard 私钥、覆盖同名连接或发起登录。", parent=self.root):
            return
        self.creating = True
        self.render()
        self.worker("import", lambda: "\n".join(vpn.import_profiles(path)) or "没有可导入的连接。")

    def check_gateway(self, name):
        if self.creating or name in self.processes:
            return
        self.creating = True
        self.render()
        self.footer.config(text=f"正在检查 {name} 的证书及协议，不会发起登录…")
        def check():
            kind = vpn.probe(name)
            return f"{name} · 证书和 {kind} 握手通过。\n未提交账号密码，未触发短信。"
        self.worker("probe", check)

    def review_certificate(self, review):
        self.pending.clear()
        data = review.data
        name = data["name"]
        if self.tray and self.tray.hidden:
            self.tray.show()
        if self.creating or name in self.processes or vpn.state(data) != "未连接":
            messagebox.showwarning("无法核对证书", f"请在 {name} 空闲时重新点击「检查网关」。", parent=self.root)
            return
        self.creating = True
        self.render()
        w = tk.Toplevel(self.root, bg=WHITE)
        w.withdraw()
        w.title("核对网关证书")
        w.transient(self.root)
        w.resizable(False, False)
        box = tk.Frame(w, bg=WHITE, padx=24, pady=20)
        box.pack()
        label(box, "无法确认网关证书的签发机构", 15, bold=True).pack(anchor="w")
        gateway = f"{data['gateway']}:{data['port']}"
        label(box, f"{name}   ·   {gateway}", 11, BLUE,
              wraplength=495).pack(anchor="w", pady=(6, 14))
        label(box, "网关出示的服务器证书 SHA-256（尚未验证）", 10, MUTED).pack(anchor="w")
        digest = review.observed.upper()
        displayed = digest[:32] + "\n" + digest[32:]
        fingerprint = tk.Frame(box, bg=PALE, padx=12, pady=8)
        fingerprint.pack(fill="x", pady=(4, 12))
        tk.Label(fingerprint, text=displayed, font=("Consolas", 13, "bold"),
                 bg=PALE, fg=INK, justify="left").pack(side="left")
        label(box, "请通过管理员或单位可信渠道核对上方指纹。\n确认一致后可直接采用，无需重新输入。无法确认时请取消。",
              justify="left").pack(anchor="w")
        label(box, "或粘贴 SHA-256 进行比对（可选）", 10, bold=True).pack(anchor="w", pady=(14, 4))
        value = tk.StringVar()
        entry = ttk.Entry(box, textvariable=value, width=58, font=("Consolas", 11))
        entry.pack(fill="x")
        help_text = "支持 64 位十六进制，字节之间可以有冒号、空格或短横线。"
        hint = label(box, help_text, 9, MUTED)
        hint.pack(anchor="w", pady=6)
        label(box, "复检通过后仅保存到这条连接，不修改 Windows 信任库。\n更换信任设置会清除本连接原来保存的登录信息。请在「登录设置」重新保存。",
              9, MUTED, justify="left", wraplength=495).pack(anchor="w")
        actions = tk.Frame(box, bg=WHITE)
        actions.pack(fill="x", pady=(16, 0))

        def cancel(*_):
            w.destroy()
            self.creating = False
            self.render()
            self.footer.config(text=f"{name} · 已取消证书核对，未修改连接。")

        def verify(supplied):
            try:
                review.check(supplied)
            except ValueError as exc:
                hint.config(text=str(exc), fg="#a83127")
                return
            w.destroy()
            self.footer.config(text=f"{name} · 正在用已核对的指纹复检网关，不会发起登录…")

            def save():
                version = vpn.verify_and_save(review, supplied)
                return f"{name} · 证书与 {version} 握手通过，已保存指纹。\n未发起登录。准备好后请点击「连接」。"
            self.worker("probe", save)

        def adopt():
            if value.get():
                return
            if messagebox.askokcancel(
                    "确认采用此指纹",
                    f"已通过可信渠道核对 {name} 的网关证书吗？\n{gateway}\n\n{displayed}\n\n"
                    "若网关被冒充，登录信息可能泄露。\n"
                    "确认后将复检证书和协议。通过后仅为此连接保存指纹，"
                    "并清除该连接先前保存的登录信息。",
                    icon="warning", default="cancel", parent=w):
                verify(digest)

        direct = button(fingerprint, "采用此指纹", adopt, True)
        direct.pack(side="right", padx=(12, 0))
        submit = button(actions, "复检并保存", lambda: verify(value.get()), True)
        submit.pack(side="right")
        submit.config(state="disabled")
        button(actions, "取消", cancel).pack(side="right", padx=10)

        def compare(*_):
            # Keep the two paths exclusive. A pasted mismatch must block
            # both actions until the user corrects or clears the input.
            if not value.get():
                direct.config(state="normal")
                submit.config(state="disabled")
                hint.config(text=help_text, fg=MUTED)
                return
            direct.config(state="disabled")
            try:
                review.check(value.get())
            except ValueError as exc:
                hint.config(text=str(exc), fg="#a83127")
                submit.config(state="disabled")
            else:
                hint.config(text="完整指纹一致。请确认指纹来源可信后再保存。", fg="#187556")
                submit.config(state="normal")
        value.trace_add("write", compare)
        w.protocol("WM_DELETE_WINDOW", cancel)
        w.bind("<Escape>", cancel)
        center_dialog(w, self.root, entry)

    def connect_labs(self, names=None):
        if self.creating or self.processes or self.pending:
            return
        self.pending = [n for n in (names or ("lab1", "lab2")) if n in self.rows]
        if not self.pending:
            messagebox.showinfo("顺序连接", "请先创建或导入 lab1、lab2。", parent=self.root)
            return
        self.next_lab()

    def next_lab(self):
        if self.processes or self.creating:
            return
        while self.pending:
            name = self.pending.pop(0)
            if name not in self.rows:
                continue
            state = vpn.state(self.rows[name])
            if state == "未连接":
                self.search.set("")
                self.active = name
                self.action(name, "Connect")
                return

    def toggle_proxy(self, name, enabled):
        try:
            proxy.set_enabled(name, enabled)
        except (OSError, ValueError) as exc:
            messagebox.showerror("无法保存代理设置", str(exc), parent=self.root)
            self.detail()
            return
        self.revision += 1
        self.detail()
        self.footer.config(text="正在更新系统代理例外…")
        self.refresh()

    def login_settings(self, name):
        try:
            folder = vpn.profile_dir(name)
            target = vpn.vault_target(folder)
            saved = vault.read(target)
            account = saved["UserName"] if saved else ""
            del saved
        except Exception:
            messagebox.showerror("登录设置", "无法读取此连接的 Windows 凭据。", parent=self.root)
            return
        w = tk.Toplevel(self.root, bg=WHITE)
        w.withdraw()
        w.title(f"{name} · 登录设置")
        w.transient(self.root)
        w.resizable(False, False)
        box = tk.Frame(w, bg=WHITE, padx=24, pady=20)
        box.pack()
        label(box, name + "  ·  " + self.rows[name]["gateway"], 13, bold=True,
              wraplength=420, justify="left").grid(row=0, columnspan=2, sticky="w")
        label(box, "VPN 账号").grid(row=1, column=0, sticky="w", pady=12)
        user = ttk.Entry(box, width=34)
        user.insert(0, account)
        user.grid(row=1, column=1, padx=12)
        label(box, "VPN 密码").grid(row=2, column=0, sticky="w")
        password = ttk.Entry(box, width=34, show="●", exportselection=False)
        password.grid(row=2, column=1, padx=12)
        hint = "账号密码已保存；输入新密码可替换。" if account else "在本机 Windows 凭据管理器保存账号密码。"
        label(box, hint + "\n下次连接时，按网关提示在弹窗中输入短信验证码。",
              9, MUTED, justify="left").grid(row=3, columnspan=2, sticky="w", pady=14)
        def apply(remove=False):
            try:
                if vpn.vault_target(folder) != target:
                    raise ValueError("连接配置已变化，请重新打开登录设置。")
                if remove:
                    if not messagebox.askyesno("清除登录信息", f"清除 {name} 保存的账号密码？", parent=w, default="no"):
                        return
                    vault.forget(target)
                elif password.get() or not account or user.get().strip() != account:
                    vault.save(target, user.get(), password.get())
            except ValueError as exc:
                messagebox.showerror("登录设置", str(exc), parent=w)
                return
            except Exception:
                messagebox.showerror("登录设置", "Windows 凭据管理器操作失败。", parent=w)
                return
            password.delete(0, "end")
            w.destroy()
        if account:
            button(box, "清除已存凭据", lambda: apply(True)).grid(row=4, column=0, sticky="w")
        button(box, "保存", apply, True).grid(row=4, column=1, sticky="e")
        w.bind("<Escape>", lambda _: w.destroy())
        center_dialog(w, self.root, password if account else user)

    def show_login(self, request):
        if self.tray and self.tray.hidden:
            self.tray.show()
        elif self.root.state() == "iconic":
            self.root.deiconify()
        sms = request.kind == "sms"
        title = "短信验证" if sms else "VPN 登录"
        w = tk.Toplevel(self.root, bg=WHITE)
        w.withdraw()
        self.login_dialog = (request, w)
        w.title(f"{request.name} · {title}")
        w.transient(self.root)
        w.resizable(False, False)
        box = tk.Frame(w, bg=WHITE, padx=24, pady=20)
        box.pack()
        label(box, title, 16, bold=True).pack(anchor="w")
        label(box, f"{request.name}   ·   {request.gateway}", 11, BLUE,
              wraplength=420).pack(anchor="w", pady=(4, 14))
        fields = []
        for caption in (("短信验证码",) if sms else ("VPN 账号", "VPN 密码")):
            label(box, caption).pack(anchor="w")
            field = ttk.Entry(box, width=38, exportselection=False,
                              show="" if caption == "VPN 账号" else "●")
            field.pack(fill="x", pady=(4, 10))
            fields.append(field)
        hint = label(box, "本次输入不会自动保存。可在「登录设置」保存账号密码。" if not sms else "",
                     9, MUTED, wraplength=420, justify="left")
        hint.pack(anchor="w")
        warning = label(box, "", 9, "#a83127", wraplength=420)
        warning.pack(anchor="w", pady=(3, 0))
        actions = tk.Frame(box, bg=WHITE)
        actions.pack(fill="x", pady=(8, 0))

        def finish(cancel=False):
            if self.login_dialog != (request, w):
                return
            try:
                if cancel:
                    self.pending.clear()
                    request.reply()
                elif sms:
                    request.reply(fields[0].get().strip())
                else:
                    request.reply(fields[0].get().strip(), fields[1].get())
            except ValueError as exc:
                warning.config(text=str(exc))
                return
            self.dismiss_login()
            self.footer.config(text=f"{request.name} · " + ("正在取消登录…" if cancel else "已提交，请等待网关响应…"))

        button(actions, "验证" if sms else "登录", finish, True).pack(side="right")
        button(actions, "取消", lambda: finish(True)).pack(side="right", padx=10)
        w.protocol("WM_DELETE_WINDOW", lambda: finish(True))
        w.bind("<Escape>", lambda _: finish(True))
        w.bind("<Return>", lambda _: finish())
        if not sms:
            def focus_password(_):
                fields[1].focus_set()
                return "break"
            fields[0].bind("<Return>", focus_password)
        center_dialog(w, self.root, fields[0])
        if sms:
            def tick():
                remaining = max(0, int(request.deadline - time.monotonic() + .999))
                hint.config(text=f"剩余 {remaining} 秒，过期不会重发。")
                if remaining:
                    w.timer = w.after(500, tick)
            tick()

    def dismiss_login(self):
        _, w = self.login_dialog
        self.login_dialog = None
        if hasattr(w, "timer"):
            w.after_cancel(w.timer)
        w.destroy()

    def poll_login(self):
        if self.login_dialog:
            request, _ = self.login_dialog
            proc = self.processes.get(request.name)
            if proc is None or proc.prompt is not request or request.done:
                self.dismiss_login()
        if self.login_dialog or self.creating or self.root.grab_current():
            return
        for proc in self.processes.values():
            request = proc.prompt
            if request is not None and not request.done:
                self.show_login(request)
                return

    def action(self, name, mode):
        if self.creating or (name in self.processes and not (mode == "Stop" and self.processes[name].mode == "Connect")):
            return
        if mode == "Stop":
            impact = "将释放本次创建的网卡与路由，保留连接设置。"
            if not messagebox.askokcancel("停止连接", f"停止 {name} 将中断其业务连接。" + impact, parent=self.root):
                return
            self.pending.clear()
        try:
            self.processes[name] = vpn.terminal(name, mode)
            self.revision += 1
            self.render()
        except Exception as exc:
            messagebox.showerror("操作失败", str(exc), parent=self.root)

    def worker(self, kind, fn):
        def work():
            try:
                self.events.put((kind, fn(), None))
            except vpn.CertificateReview as exc:
                self.events.put((kind, None, exc.with_traceback(None)))
            except Exception as exc:
                self.events.put((kind, None, str(exc)))
        threading.Thread(target=work, daemon=True).start()

    def refresh(self):
        if self.loading:
            return
        self.loading = True
        revision = self.revision
        def collect():
            rows = vpn.profiles()
            try:
                states, warning = proxy.refresh(rows)
                return rows, states, warning, revision
            except Exception as exc:
                return rows, dict.fromkeys(rows, "状态未知"), "状态读取失败：" + str(exc), revision
        self.worker("refresh", collect)

    def poll(self):
        if self.tray:
            self.tray.process_pending()
        if getattr(self, "batch_event", None) and vpn.batch_requested(self.batch_event):
            self.connect_labs()
        self.poll_login()
        for name, proc in list(self.processes.items()):
            if proc.poll() is not None:
                del self.processes[name]
                if self.login_dialog and self.login_dialog[0].name == name:
                    self.dismiss_login()
                self.revision += 1
                self.states.pop(name, None)
                self.refresh()
                if proc.cancelled:
                    self.pending.clear()
                    self.footer.config(text=f"{name} · 已取消登录，未重试。")
                elif isinstance(proc.error, vpn.CertificateReview):
                    self.review_certificate(proc.error)
                elif proc.error:
                    if self.tray and self.tray.hidden:
                        self.tray.show()
                    if self.pending:
                        if not messagebox.askokcancel(name + " · 未完成", proc.error +
                                f"\n是否跳过 {name}，继续连接 {self.pending[0]}？", default="cancel", parent=self.root):
                            self.pending.clear()
                    else:
                        title = "连接失败" if proc.mode == "Connect" else "操作失败"
                        messagebox.showerror(f"{name} · {title}", proc.error, parent=self.root)
            elif proc.mode == "Connect":
                phase = vpn.state(self.rows[name])
                if self.states.get(name) != phase:
                    self.states[name] = phase
                    self.render()
        while not self.events.empty():
            kind, data, error = self.events.get()
            if kind == "refresh":
                self.loading = False
                if data:
                    rows, states, error, revision = data
                    if revision != self.revision:
                        self.refresh()
                        continue
                    self.rows, self.states = rows, states
                    self.proxy_error = error
                    if self.tray:
                        self.tray.update(states)
                self.footer.config(text=error.splitlines()[0][:76] if error else
                                   f"{len(self.rows)} 个连接   ·   更新于 {datetime.now():%H:%M:%S}")
                self.render()
                if hasattr(self, "timer"):
                    self.root.after_cancel(self.timer)
                self.timer = self.root.after(60_000, self.refresh)
                if self.pending:
                    self.next_lab()
            elif kind in ("probe", "import"):
                self.creating = False
                self.revision += 1
                self.rows = vpn.profiles()
                self.refresh()
                self.render()
                if isinstance(error, vpn.CertificateReview):
                    self.review_certificate(error)
                elif error:
                    messagebox.showerror("操作未完成", error, parent=self.root)
                else:
                    messagebox.showinfo("网关检查" if kind == "probe" else "导入旧版", data, parent=self.root)
            else:
                self.creating = False
                self.revision += 1
                if kind != "delete":
                    self.save_button.config(state="normal", text="保存修改" if kind == "edit" else "创建连接")
                if error:
                    messagebox.showerror("操作未完成", error, parent=self.root if kind == "delete" else self.dialog)
                else:
                    if kind == "delete":
                        notice = "已清除本版登录凭据。配置已归档到"
                        messagebox.showinfo("连接已删除", f"{notice}\n{data}", parent=self.root)
                    else:
                        self.dialog.destroy()
                        self.dialog = None
                    self.rows = vpn.profiles()
                    self.active = None if kind == "delete" else data
                    self.states = {k: v for k, v in self.states.items() if k in self.rows and k != self.active}
                    self.search.set("")
                self.render()
                self.refresh()
        self.root.after(200, self.poll)

    def delete(self, name):
        if self.creating or name in self.processes:
            return
        notice = "配置将归档，本版保存的登录凭据会清除，旧版不受影响。"
        if not messagebox.askyesno("删除连接", f"删除 {name}？\n\n这会中断该实例的连接，移除其网卡和路由，并将其从列表移除。" + notice, default="no", parent=self.root):
            return
        self.creating = True
        self.render()
        self.footer.config(text=f"正在移除 {name}，如出现 Windows 授权提示，请在本机确认。")
        self.worker("delete", lambda: vpn.archive(name))

    def new_dialog(self, name=None):
        if self.creating or name in self.processes:
            return
        if self.dialog and self.dialog.winfo_exists():
            self.dialog.lift()
            return
        w = self.dialog = tk.Toplevel(self.root, bg=WHITE)
        w.withdraw()
        heading = f"编辑连接 · {name}" if name else "新建 lab 连接"
        w.title("UniVPN · " + heading)
        w.transient(self.root)
        w.resizable(False, False)
        box = tk.Frame(w, bg=WHITE, padx=24, pady=20)
        box.pack()
        label(box, heading, 17, bold=True).grid(row=0, columnspan=2, sticky="w", pady=(0, 16))
        number = 1
        while (vpn.PRIVATE / f"lab{number}").exists():
            number += 1
        entries = []
        row = self.rows[name].copy() if name else {}
        gateway_text = w.gateway_text = tk.StringVar(value=row.get("gateway", ""))
        for i, (key, default) in enumerate([("实例名称", name or f"lab{number}"), ("VPN 网关（主机:端口）", row.get("gateway", "")),
                                           ("目标 IP / CIDR", ", ".join(row.get("targets", []))),
                                           ("证书 SHA-256（可选）", row.get("pin", ""))], 1):
            label(box, key).grid(row=i, column=0, sticky="w", padx=(0, 15), pady=8)
            entry = ttk.Entry(box, width=39)
            entry.insert(0, default)
            entry.grid(row=i, column=1, sticky="ew")
            entries.append(entry)
        entries[1].configure(textvariable=gateway_text)
        if name:
            entries[0].configure(state="readonly")
            gateway_text.trace_add("write", lambda *_: entries[3].delete(0, "end"))
            if row["pin"]:
                def copy_pin():
                    w.clipboard_clear()
                    w.clipboard_append(row["pin"].upper())
                    copy.config(text="已复制")
                copy = button(box, "复制已存指纹", copy_pin)
                copy.grid(row=4, column=2, padx=(10, 0))
                gateway_text.trace_add("write", lambda *_: copy.config(state="disabled"))
        label(box, "多个目标用逗号分隔。登录时仅检查 VPN 隧道状态。\n仅填写已独立核对的证书指纹。留空时使用系统证书校验。",
              9, MUTED, justify="left").grid(row=6, columnspan=2, sticky="w", pady=10)
        def submit():
            if self.creating:
                return
            values = [e.get().strip() for e in entries]
            try:
                config = vpn.network_config(*values, editing=bool(name))
            except ValueError as exc:
                messagebox.showerror("检查网络参数", str(exc), parent=w)
                return
            if name:
                unchanged = (config["gateway"] + ":" + str(config["port"]) == row["gateway"]
                             and config["allowed_cidrs"] == row["targets"]
                             and config.get("approved_certificate_sha256", "").lower() == row["pin"].lower())
                if unchanged:
                    w.destroy()
                    return
                if not messagebox.askokcancel("保存配置", f"保存将释放 {name} 的当前连接和路由。保存后点击「连接」，使用新配置登录。", default="cancel", parent=w):
                    return
            self.creating = True
            self.save_button.config(state="disabled", text="正在保存…" if name else "正在创建…")
            def init():
                if name:
                    vpn.edit(name, config, row)
                else:
                    vpn.create(values[0], config)
                return values[0]
            self.worker("edit" if name else "create", init)
        self.save_button = button(box, "保存修改" if name else "创建连接", submit, True)
        self.save_button.grid(row=7, column=1, sticky="e", pady=(6, 0))
        w.protocol("WM_DELETE_WINDOW", lambda: None if self.creating else w.destroy())
        center_dialog(w, self.root, entries[1])


if __name__ == "__main__":
    ctypes.windll.user32.SetProcessDPIAware()
    if "--self-test" in sys.argv:
        import subprocess
        try:
            window = tk.Tk()
            window.withdraw()
            window.update_idletasks()
            window.destroy()
            vault.read("UniVPN Desktop 2/installation-check")
            subprocess.run([str(vpn.ENGINE), "--self-test"], check=True, timeout=15,
                           creationflags=subprocess.CREATE_NO_WINDOW)
        except Exception:
            sys.exit(1)
        sys.exit(0)
    vpn.elevate_manager()
    mutex_name = "Local\\UniVPNDesktop2Manager"
    mutex = ctypes.windll.kernel32.CreateMutexW(None, False, mutex_name)
    if ctypes.windll.kernel32.GetLastError() == 183:
        hwnd = ctypes.windll.user32.FindWindowW(None, TITLE)
        if hwnd:
            ctypes.windll.user32.ShowWindow(hwnd, 9)
            ctypes.windll.user32.SetForegroundWindow(hwnd)
        if vpn.initial_labs([arg for arg in sys.argv[1:] if arg != "--elevated"]) == ["lab1","lab2"]:
            vpn.request_batch()
    else:
        root = tk.Tk()
        if getattr(sys, "frozen", False):
            root.iconbitmap(default=str(vpn.BIN / "uni.ico"))
        manager = Manager(root)
        manager.batch_event = vpn.batch_event()
        root.protocol("WM_DELETE_WINDOW", lambda: None if manager.creating else root.destroy())
        try:
            manager.tray = Tray(root, vpn.BIN / "uni.ico", vpn.ROOT / "window.json", lambda: manager.creating)
        except OSError:
            manager.close_settings.config(state="disabled")
            messagebox.showwarning("托盘不可用", "本次启动未能注册 Windows 托盘图标，关闭窗口将退出管理器。", parent=root)
        try:
            root.mainloop()
        finally:
            if manager.tray:
                manager.tray.dispose()
