"""Windows 2.0 backend. No Docker, WSL or WireGuard service is required."""
import ctypes
from ctypes import wintypes as wt
from datetime import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time

import vpn_credentials as vault
from vpn_config import NAME, network_config as validate_network, normalize_pin

ROOT = Path(os.environ["LOCALAPPDATA"]) / "UniVPN Desktop 2"
PRIVATE = ROOT / "profiles"
BIN = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent / "windows" / "bin"
ENGINE = BIN / "UniVPN-Engine.exe"
LEGACY = "Legacy"


def network_config(name, gateway, targets, pin, *, editing=False):
    data = validate_network(name, gateway, targets, pin, editing=editing, directory=PRIVATE)
    nets = [ipaddress.IPv4Network(n) for n in data["allowed_cidrs"]]
    for i, net in enumerate(nets):
        if any(net.overlaps(prev) for prev in nets[:i]):
            raise ValueError("同一连接的目标范围不能相互重叠。")
        if net.network_address.is_loopback or net.network_address.is_multicast or net.network_address.is_link_local:
            raise ValueError("目标不能是回环、组播或链路本地地址。")
        if re.fullmatch(r"[0-9.]+", data["gateway"]) and ipaddress.IPv4Address(data["gateway"]) in net:
            raise ValueError("目标网段包含 VPN 网关，可能导致路由循环。")
    return data


def profile_dir(name):
    if not NAME.fullmatch(name):
        raise ValueError("实例名称无效。")
    folder = PRIVATE / name
    if folder.resolve() != PRIVATE.resolve() / name or not (folder / "profile.json").is_file():
        raise ValueError("找不到指定的本机连接。")
    return folder


def _read(folder):
    data = json.loads((folder / "profile.json").read_text("utf-8-sig"))
    if (data["name"] != folder.name or not re.fullmatch(r"[0-9a-f]{32}", data["id"])
            or data["protocol"] not in ("Auto", "V1", LEGACY)):
        raise ValueError("配置标识与目录不一致。")
    network_config(folder.name, f"{data['gateway']}:{data['port']}", ",".join(data["targets"]), data["pin"], editing=True)
    client = ipaddress.IPv4Address(data["client"])
    if not client.is_private or any(client in ipaddress.IPv4Network(n) for n in data["targets"]):
        raise ValueError("本机虚拟网卡地址与目标重叠。")
    return data


def _write(folder, data):
    with tempfile.NamedTemporaryFile(dir=folder, delete=False) as stream:
        staged = Path(stream.name)
        stream.write(json.dumps(data, indent=2).encode())
    try:
        staged.replace(folder / "profile.json")
    finally:
        staged.unlink(missing_ok=True)


def _row(data):
    return {**data, "gateway": f"{data['gateway']}:{data['port']}"}


def profiles():
    result = {}
    for path in sorted(PRIVATE.glob("*/profile.json")):
        name = path.parent.name
        if not NAME.fullmatch(name):
            continue
        try:
            result[name] = _row(_read(profile_dir(name)))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            result[name] = {"error": str(exc)}
    return result


def vault_target(folder):
    return _vault_target(_read(folder))


def _vault_target(data):
    identity = "\n".join((data["gateway"].lower(), str(data["port"]), data["pin"].lower(), data["id"]))
    return "UniVPN Desktop 2/" + data["name"] + "/" + hashlib.sha256(identity.encode()).hexdigest()


def _client(targets, rows):
    occupied = [ipaddress.IPv4Network(n) for n in targets]
    for row in rows.values():
        if "error" not in row:
            occupied.extend(ipaddress.IPv4Network(n) for n in [row["client"], *row["targets"]])
    for prefix in ("10.250", "172.29", "192.168"):
        for i in range(256):
            ip = ipaddress.IPv4Address(f"{prefix}.{i}.2")
            if not any(ip in net for net in occupied):
                return str(ip)
    raise ValueError("未找到独立的本机网卡地址。")


def create(name, config):
    if not NAME.fullmatch(name):
        raise ValueError("无效的实例名称。")
    folder = PRIVATE / name
    targets = config["allowed_cidrs"]
    data = dict(name=name, id=secrets.token_hex(16), gateway=config["gateway"], port=config["port"],
                pin=config.get("approved_certificate_sha256", ""), targets=targets,
                client=_client(targets, profiles()), protocol="Auto")
    folder.mkdir(parents=True, exist_ok=False)
    try:
        _write(folder, data)
    except Exception:
        folder.rmdir()
        raise


def import_profiles(source):
    """Copy network settings, never a WireGuard private key or the original vault entry."""
    source = Path(source)
    if (source / "full" / "univpn" / "private").is_dir():
        source = source / "full" / "univpn" / "private"
    todo = sorted(source.glob("*/profile.json"))
    if not todo:
        raise ValueError("请选择旧版安装根目录或 full\\univpn\\private 目录。")
    results = []
    for manifest in todo:
        folder = manifest.parent
        name = folder.name
        if not NAME.fullmatch(name) or folder.resolve() != source.resolve() / name:
            continue
        if (PRIVATE / name).exists():
            results.append(f"{name} · 已存在，保留原设置")
            continue
        try:
            if json.loads(manifest.read_text("utf-8-sig"))["name"] != name:
                raise ValueError("实例标识不一致")
            old = json.loads((folder / "vpn.json").read_text("utf-8-sig"))
            config = network_config(name, f"{old['gateway']}:{old['port']}", ",".join(old["allowed_cidrs"]),
                                    old.get("approved_certificate_sha256", ""))
            create(name, config)
        except (OSError, KeyError, ValueError, TypeError):
            results.append(f"{name} · 跳过无效的网络配置")
            continue
        dest = profile_dir(name)
        if (folder / "proxy-bypass.disabled").exists():
            (dest / "proxy-bypass.disabled").touch()
        try:
            credential = vault.read(vault.vault_target(folder))
            if credential:
                vault.save(vault_target(dest), credential["UserName"], vault.decode_password(credential["CredentialBlob"]))
            results.append(f"{name} · 已导入" + ("，已独立保存登录信息" if credential else ""))
        except Exception:
            results.append(f"{name} · 已导入，请重新保存登录信息")
    return results


_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_kernel.OpenEventW.argtypes = [wt.DWORD, wt.BOOL, wt.LPCWSTR]
_kernel.OpenEventW.restype = wt.HANDLE
_kernel.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
_kernel.WaitForSingleObject.restype = wt.DWORD
_kernel.SetEvent.argtypes = [wt.HANDLE]
_kernel.CloseHandle.argtypes = [wt.HANDLE]
_kernel.CreateEventW.argtypes = [wt.LPVOID, wt.BOOL, wt.BOOL, wt.LPCWSTR]
_kernel.CreateEventW.restype = wt.HANDLE
_BATCH = "Local\\UniVPNDesktop2-ConnectLabs"


def batch_event():
    return _kernel.CreateEventW(None, False, False, _BATCH)


def batch_requested(handle):
    return _kernel.WaitForSingleObject(handle, 0) == 0


def request_batch():
    handle = _kernel.OpenEventW(2, False, _BATCH)
    if handle:
        _kernel.SetEvent(handle)
        _kernel.CloseHandle(handle)


def _event(row, phase, signal=False):
    handle = _kernel.OpenEventW(2 if signal else 0x100000, False, "Local\\UniVPNDesktop2-" + row["id"] + "-" + phase)
    if not handle:
        code = ctypes.get_last_error()
        if code == 2 and not signal:
            return False
        raise ctypes.WinError(code)
    try:
        if signal:
            if not _kernel.SetEvent(handle):
                raise ctypes.WinError(ctypes.get_last_error())
            return True
        return _kernel.WaitForSingleObject(handle, 0) == 0
    finally:
        _kernel.CloseHandle(handle)


def state(row):
    if "error" in row:
        return "配置异常"
    if not _event(row, "live"):
        return "未连接"
    if _event(row, "ready"):
        return "已连接"
    if _event(row, "logged"):
        return "待配路由"
    if _event(row, "otp"):
        return "等待验证码"
    return "登录中"


def status(rows):
    return {name: state(row) for name, row in rows.items()}


def _stop(row):
    if _event(row, "live"):
        _event(row, "stop", True)
        for _ in range(100):
            if not _event(row, "live"):
                return
            time.sleep(0.1)
        raise RuntimeError("连接还未停止，请检查登录窗口。")


def edit(name, config, expected):
    folder = profile_dir(name)
    old = _read(folder)
    if _row(old) != expected:
        raise ValueError("连接已变化，请重新打开编辑窗口。")
    old_target = vault_target(folder)
    new = dict(old, gateway=config["gateway"], port=config["port"], targets=config["allowed_cidrs"],
               pin=config.get("approved_certificate_sha256", ""))
    if any(old[k] != new[k] for k in ("gateway", "port", "pin")):
        new["protocol"] = "Auto"
    if any(ipaddress.ip_address(old["client"]) in ipaddress.ip_network(n) for n in new["targets"]):
        new["client"] = _client(new["targets"], profiles())
    _stop(old)
    _write(folder, new)
    if vault_target(folder) != old_target:
        vault.forget(old_target)


def archive(name):
    folder = profile_dir(name)
    data = _read(folder)
    target = vault_target(folder)
    _stop(data)
    store = ROOT / "archived-profiles"
    store.mkdir(parents=True, exist_ok=True)
    dest = store / (name + "-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    folder.rename(dest)
    vault.forget(target)
    return dest


class CertificateReview(RuntimeError):
    """The unverified observation is valid only for this exact profile snapshot."""
    def __init__(self, data, observed):
        super().__init__("Windows 无法确认网关证书的签发机构。")
        self.data = data.copy()
        self.observed = normalize_pin(observed)

    def check(self, supplied):
        approved = normalize_pin(supplied)
        if self.data["pin"] or approved != self.observed:
            raise ValueError("指纹不一致。请停止连接，联系管理员确认网关和证书。")
        return approved


def _probe(folder, data, approved=None):
    args = [str(ENGINE), "probe", data["name"]]
    if approved:
        args.append(approved)
    result = subprocess.run(args, cwd=BIN, stdin=subprocess.DEVNULL,
                            capture_output=True, encoding="utf8", errors="replace", timeout=40,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    version = result.stdout.strip()
    if _read(folder) != data:
        raise ValueError("检查期间配置已变化，请重试。")
    if result.returncode == 30 and not data["pin"] and not approved and re.fullmatch(r"[0-9a-f]{64}", version):
        raise CertificateReview(data, version)
    if result.returncode or version not in ("V1", LEGACY):
        raise RuntimeError((result.stderr.strip() or "无法确认网关协议")[:360])
    return version


def probe(name):
    folder = profile_dir(name)
    data = _read(folder)
    version = _probe(folder, data)
    if data["protocol"] != version:
        _write(folder, dict(data, protocol=version))
    return version


def verify_and_save(review, supplied):
    """Match the user-confirmed pin, recheck TLS and the protocol, then save."""
    approved = review.check(supplied)
    data = review.data
    folder = profile_dir(data["name"])
    if _read(folder) != data or _event(data, "live"):
        raise ValueError("连接配置或运行状态已变化。请重新检查网关。")
    old_target = vault_target(folder)
    version = _probe(folder, data, approved)
    if _event(data, "live"):
        raise ValueError("连接已启动，未修改证书设置。")
    _write(folder, dict(data, pin=approved, protocol=version))
    # Same identity-change policy as editing a profile. Never reuse an
    # older, unpinned credential under a new trust binding.
    vault.forget(old_target)
    return version


class _ExecuteInfo(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD), ("fMask", wt.DWORD), ("hwnd", wt.HWND),
                ("lpVerb", wt.LPCWSTR), ("lpFile", wt.LPCWSTR), ("lpParameters", wt.LPCWSTR),
                ("lpDirectory", wt.LPCWSTR), ("nShow", ctypes.c_int), ("hInstApp", wt.HINSTANCE),
                ("lpIDList", wt.LPVOID), ("lpClass", wt.LPCWSTR), ("hkeyClass", wt.HKEY),
                ("dwHotKey", wt.DWORD), ("hIcon", wt.HANDLE), ("hProcess", wt.HANDLE)]


class LoginRequest:
    """A one-use input request for a single child process. Never store submitted values."""
    def __init__(self, kind, row, pipe):
        self.kind, self.pipe = kind, pipe
        self.name = row["name"]
        self.gateway = f"{row['gateway']}:{row['port']}"
        self.deadline = time.monotonic() + 120 if kind == "sms" else None
        self.done = False

    def reply(self, *values):
        if self.done:
            return
        limits = (31,) if self.kind == "sms" else (256, 128)
        if values and len(values) != len(limits):
            raise ValueError("输入项不完整。")
        buf = bytearray()
        try:
            for value, limit in zip(values, limits):
                size = len(value.encode("utf-8"))
                if not 0 < size <= limit or "\0" in value:
                    raise ValueError("请检查输入内容。验证码最多 31 字节。" if self.kind == "sms"
                                     else "请填写账号和密码。账号最多 256 字节，密码最多 128 字节。")
                buf.extend(size.to_bytes(2, "big"))
                buf.extend(value.encode("utf-8"))
            if not values:
                buf.extend(b"\0\0")  # cancel
            self.done = True
            try:
                if self.pipe.write(buf) != len(buf):
                    self.pipe.close()
            except (OSError, ValueError):
                # A timeout or Stop may close the reader while the dialog is open.
                # The worker reports the engine's final outcome to the GUI.
                self.pipe.close()
        finally:
            buf[:] = b"\0" * len(buf)


class LoginCancelled(Exception):
    pass


def _login_failure(code, detail):
    causes = {20: "等待网关或验证码超时", 21: "已取消登录", 22: "网关要求重新认证或拒绝了当前验证",
              24: "Legacy 二进制认证记录长度异常", 25: "Legacy 返回未知认证格式",
              26: "Legacy 返回空的认证响应", 27: "Legacy 返回网页或 XML，无法确认认证结果",
              28: "Legacy 返回 JSON，无法确认认证结果",
              29: "Legacy 网关只返回了登录相关文本，无法确认短信验证通过，未建立隧道",
              30: "系统不信任网关证书的签发机构。请点击「检查网关」核对证书 SHA-256",
              31: "网关证书与已保存的指纹不一致。请向管理员确认地址及证书是否已更换",
              32: "证书已过期或尚未生效。请检查系统时间及网关证书有效期",
              33: "证书名称与网关不匹配。请使用管理员提供的正确地址",
              34: "无法验证网关证书，请联系管理员核对证书链"}
    if code == 21:
        raise LoginCancelled()
    reason = causes.get(code, "登录未完成")
    if detail and detail not in reason:
        reason += "\n" + detail
    raise RuntimeError(reason + "\n本次操作已结束，未自动重试。")


def _launch(row, operation):
    # The installed manager already has admin rights. Each connection gets
    # its own anonymous pipes, with no console, shell, or secrets in argv.
    proc = subprocess.Popen([str(ENGINE), "connect-ui", row["name"]], cwd=BIN,
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            creationflags=subprocess.CREATE_NO_WINDOW, bufsize=0)
    detail = ""
    seen = set()
    try:
        while True:
            line = proc.stdout.readline(2048)
            if not line:
                _login_failure(proc.wait(), detail)
            event = line.decode("utf-8", "replace").rstrip("\r\n")
            if event == "ready":
                return
            if event.startswith("UniVPN: "):
                detail = event[8:][:400]
                continue
            kind, _, identity = event.partition(" ")
            if kind not in ("credentials", "sms"):
                continue
            if (identity != _vault_target(row) or kind in seen or "sms" in seen
                    or operation is None):
                raise RuntimeError("登录窗口和当前连接不匹配，已停止本次认证。")
            seen.add(kind)
            operation.prompt = LoginRequest(kind, row, proc.stdin)
    finally:
        if operation is not None:
            operation.prompt = None
        proc.stdin.close()
        proc.stdout.close()
        # A ready tunnel can outlive the manager. On protocol errors the
        # child sees EOF and exits. Reap it asynchronously in either case.
        if proc.poll() is None:
            threading.Thread(target=proc.wait, daemon=True).start()


def initial_labs(args):
    if args == ["--labs"]:
        return ["lab1", "lab2"]
    if len(args) >= 2 and args[0] == "--connect" and all(NAME.fullmatch(n) for n in args[1:]):
        return list(dict.fromkeys(args[1:]))
    return []


def elevate_manager():
    """Elevate only the installed application, forwarding validated profile names."""
    if not getattr(sys, "frozen", False) or ctypes.windll.shell32.IsUserAnAdmin():
        return
    if "--elevated" in sys.argv:
        raise RuntimeError("管理器未获得管理员权限。")
    names = initial_labs(sys.argv[1:])
    args = ["--elevated"]
    if names:
        args.extend(["--connect", *names])
    info = _ExecuteInfo()
    info.cbSize, info.fMask, info.nShow = ctypes.sizeof(info), 0x100, 1
    info.lpVerb, info.lpFile = "runas", sys.executable
    info.lpParameters, info.lpDirectory = subprocess.list2cmdline(args), str(BIN)
    if not ctypes.WinDLL("shell32", use_last_error=True).ShellExecuteExW(ctypes.byref(info)):
        code = ctypes.get_last_error()
        if code != 1223:
            raise ctypes.WinError(code)
        sys.exit(1)
    sys.exit(0)


def _act(name, mode, operation=None):
    row = _read(profile_dir(name))
    if mode == "Stop":
        _stop(row)
    elif mode == "CheckRoutes":
        _event(row, "repair", True)
        for _ in range(60):
            if _event(row, "ready"):
                return
            time.sleep(.1)
        raise RuntimeError("路由仍未就绪，请检查目标网段冲突。")
    elif mode == "Connect":
        if _event(row, "live"):
            raise RuntimeError("此连接已有登录进程，请查看原登录窗口。")
        if row["protocol"] == "Auto":
            probe(name)
            row = _read(profile_dir(name))
        _launch(row, operation)
    else:
        raise ValueError("操作无效。")


class Operation:
    """Complete on tunnel readiness rather than waiting for the tunnel to stop."""
    def __init__(self, name, mode):
        self.error = ""
        self.prompt = None
        self.cancelled = False
        self.mode = mode
        self.thread = threading.Thread(target=self._run, args=(name,), daemon=True)
        self.thread.start()

    def _run(self, name):
        try:
            _act(name, self.mode, self)
        except LoginCancelled:
            self.cancelled = True
        except CertificateReview as exc:
            self.error = exc.with_traceback(None)
        except Exception as exc:
            self.error = str(exc)

    def poll(self):
        return None if self.thread.is_alive() else int(bool(self.error))


def terminal(name, mode):
    return Operation(name, mode)
