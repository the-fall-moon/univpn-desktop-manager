"""Local UniVPN profiles, Docker status, and profile operations."""
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import tempfile
from datetime import datetime

ROOT = Path(__file__).resolve().parent
CLIENT = ROOT / "full" / "univpn"
PRIVATE = CLIENT / "private"
DOCKER = shutil.which("docker.exe") or str(
    Path(os.environ["LOCALAPPDATA"]) / "Programs/DockerDesktop/resources/bin/docker.exe")
PS = str(Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe")
IMAGE = "javazero/univpn-docker-gateway:0.4.0-full"
NAME = re.compile(r"[a-z][a-z0-9-]{0,23}")
ENV = dict(os.environ, DOCKER_CONTEXT="desktop-linux")
ENV.pop("PSMODULEPATH", None)
ENV["PATH"] = str(Path(DOCKER).parent) + os.pathsep + ENV["PATH"]


def run(args, timeout=15, check=True):
    result = subprocess.run(args, cwd=CLIENT, env=ENV, capture_output=True,
                            encoding="utf-8", errors="replace", timeout=timeout,
                            creationflags=subprocess.CREATE_NO_WINDOW)
    if check and result.returncode:
        raise RuntimeError((result.stderr or result.stdout or "命令执行失败").strip()[-1500:])
    return result.stdout.strip()


def profiles():
    rows = {}
    for path in sorted(PRIVATE.glob("*/profile.json")):
        name = path.parent.name
        if not NAME.fullmatch(name):
            continue
        try:
            meta = json.loads(path.read_text("utf-8-sig"))
            vpn = json.loads((path.parent / "vpn.json").read_text("utf-8-sig"))
            if name != meta["name"]:
                raise ValueError("实例名称与目录不一致")
            rows[name] = dict(gateway=f"{vpn['gateway']}:{vpn['port']}",
                              targets=vpn["allowed_cidrs"], client=vpn["wireguard_client"],
                              probe=f"{vpn['probe']['host']}:{vpn['probe']['port']}",
                              port=meta["udp_port"], subnet=meta["access_subnet"],
                              pin=vpn.get("approved_certificate_sha256", ""))
        except (OSError, ValueError, KeyError, TypeError) as exc:
            rows[name] = {"error": str(exc)}
    return rows


def windows_routes():
    command = ("$ErrorActionPreference='Stop'; "
               "@(Get-NetRoute -AddressFamily IPv4 | Select-Object InterfaceAlias,DestinationPrefix)"
               " | ConvertTo-Json -Compress")
    data = json.loads(run([PS, "-NoProfile", "-Command", command]) or "[]")
    return [data] if isinstance(data, dict) else data


def status(rows):
    running = set(run([DOCKER, "ps", "--format", "{{.Names}}"]).splitlines())
    routes = {(r["InterfaceAlias"], r["DestinationPrefix"]) for r in windows_routes()}
    result = {}
    for name, row in rows.items():
        container = f"univpn-{name}-vpn-1"
        if "error" in row:
            result[name] = "配置异常"
        elif container not in running:
            result[name] = "未连接"
        else:
            try:
                s = json.loads(run([DOCKER, "exec", container, "vpnctl", "status"], check=False))
                if s.get("authenticated") and s.get("data_plane_ready"):
                    routed = all((f"univpn-{name}", cidr) in routes for cidr in row["targets"])
                    result[name] = "已连接" if routed else "等待路由"
                else:
                    result[name] = {"idle": "待登录", "awaiting_sms": "等待验证码",
                                    "failed": "认证失败"}.get(s.get("state"), "准备中")
            except (ValueError, subprocess.TimeoutExpired):
                result[name] = "状态未知"
    return result


def network_config(name, gateway, targets, probe, pin, *, editing=False):
    if not NAME.fullmatch(name) or os.path.isreserved(name):
        raise ValueError("实例名须以小写字母开头，限 24 位小写字母、数字或连字符。")
    if not editing and (PRIVATE / name).exists():
        raise ValueError("实例名已使用，请换一个名称。")

    def endpoint(value, default):
        host, sep, port = value.partition(":")
        if not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            raise ValueError("请填写有效的主机名或 IPv4 地址。")
        if re.fullmatch(r"[0-9.]+", host):
            ipaddress.IPv4Address(host)
        port = int(port) if sep else default
        if not 1 <= port <= 65535:
            raise ValueError("端口须在 1 到 65535 之间。")
        return host, port

    host, port = endpoint(gateway, 443)
    nets = [ipaddress.IPv4Network(x) for x in re.split(r"[,，\s]+", targets) if x]
    if not nets or any(n.prefixlen == 0 for n in nets) or len(set(nets)) != len(nets):
        raise ValueError("目标须为不重复的 IPv4 或 IPv4 CIDR，且不能是默认路由。")
    if not probe and len(nets) == 1 and nets[0].prefixlen == 32:
        probe = str(nets[0].network_address)
    peer, ssh_port = endpoint(probe, 22)
    if not any(ipaddress.IPv4Address(peer) in n for n in nets):
        raise ValueError("SSH 探针必须位于目标范围内。")
    config = dict(gateway=host, port=port, allowed_cidrs=list(map(str, nets)),
                  probe=dict(host=peer, port=ssh_port, banner_prefix="SSH-2.0-"))
    if pin:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", pin):
            raise ValueError("证书指纹须为独立核对过的 64 位十六进制 SHA-256。")
        config["approved_certificate_sha256"] = pin.lower()
    return config


def create(name, config):
    run([DOCKER, "desktop", "start", "--timeout", "180"], timeout=190)
    rows = profiles()
    if any("error" in row for row in rows.values()):
        raise ValueError("已有实例配置无法读取，无法分配接入网段。")
    busy = set(config["allowed_cidrs"])
    busy.update(r["DestinationPrefix"] for r in windows_routes() if r["DestinationPrefix"] != "0.0.0.0/0")
    for row in rows.values():
        busy.update([row["subnet"], *row["targets"]])
    ids = run([DOCKER, "network", "ls", "-q"]).splitlines()
    if ids:
        for net in json.loads(run([DOCKER, "network", "inspect", *ids])):
            busy.update(c["Subnet"] for c in net["IPAM"].get("Config") or [] if c.get("Subnet"))
    networks = [ipaddress.ip_network(c, strict=False) for c in busy if ":" not in c]
    candidates = (ipaddress.IPv4Network(f"{prefix}.{i}.0.0/30")
                  for prefix, indexes in [(10, range(203, 256)), (172, range(16, 32)), (192, [168])]
                  for i in indexes)
    subnet = next((n for n in candidates if all(not n.overlaps(b) for b in networks)), None)
    if subnet is None:
        raise ValueError("未找到空闲的私有接入网段。")
    used = {r["port"] for r in rows.values()}
    for port in range(51829, 65536):
        if port in used:
            continue
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                sock.bind(("127.0.0.1", port))
                break
            except OSError:
                continue
    else:
        raise ValueError("未找到空闲 UDP 端口。")
    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp) / "gateway.json"
        source.write_text(json.dumps(config), "utf-8")
        run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(CLIENT / "univpn.ps1"),
             "-Mode", "Init", "-Name", name, "-GatewayConfig", str(source), "-Image", IMAGE,
             "-UdpPort", str(port), "-AccessSubnet", str(subnet)], timeout=180)


def profile_dir(name):
    folder = PRIVATE / name
    if (not NAME.fullmatch(name) or folder.resolve() != PRIVATE.resolve() / name
            or not (folder / "profile.json").is_file()):
        raise ValueError("找不到指定的本地连接。")
    meta = json.loads((folder / "profile.json").read_text("utf-8-sig"))
    if meta["name"] != name:
        raise ValueError("配置名称与目录不一致。")
    return folder


def release_profile(name, folder):
    """Release only this profile's service and Compose resources before changing files."""
    run([DOCKER, "desktop", "start", "--timeout", "180"], timeout=190)
    service = run([PS, "-NoProfile", "-Command",
                   f"$ErrorActionPreference='Stop'; (Get-CimInstance Win32_Service -Filter "
                   f"\"Name='WireGuardTunnel`$univpn-{name}'\").PathName"])
    if service:
        tunnel = folder / f"univpn-{name}.conf"
        parts = re.split(r"\s+/tunnelservice\s+", service, flags=re.I)
        if len(parts) != 2 or Path(parts[1].strip('"')).resolve() != tunnel.resolve():
            raise RuntimeError("同名网卡服务使用了其他配置，已取消操作。")
        run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(CLIENT / "univpn.ps1"),
             "-Mode", "Remove", "-Name", name], timeout=240)
    else:
        run([DOCKER, "compose", "-f", str(folder / "compose.yml"), "-p", "univpn-" + name,
             "down"], timeout=120)


def edit(name, config, expected):
    import vpn_credentials as vault
    folder = profile_dir(name)
    previous_target = vault.vault_target(folder)
    if profiles().get(name) != expected:
        raise ValueError("配置已变化，请重新打开编辑窗口。")
    source = ROOT / f"vpn-source-{name}.json"
    runtime = folder / "vpn.json"
    tunnel = folder / f"univpn-{name}.conf"
    current = json.loads(runtime.read_text("utf-8-sig"))
    new = {**current, **config}
    if not config.get("approved_certificate_sha256"):
        new.pop("approved_certificate_sha256", None)
    if new == current:
        return
    nets = [ipaddress.IPv4Network(c) for c in config["allowed_cidrs"]]
    if any(n.overlaps(ipaddress.IPv4Network(expected["subnet"])) for n in nets):
        raise ValueError("目标范围与本实例的 WireGuard 接入网段重叠。")
    text = tunnel.read_text("utf-8-sig")
    changed, count = re.subn(r"(?m)^AllowedIPs[ \t]*=[^\n]*$", "AllowedIPs = " + ", ".join(map(str, nets)), text)
    if count != 1:
        raise ValueError("WireGuard 配置中未找到唯一的 AllowedIPs。")
    updates = {runtime: json.dumps(new, indent=2), tunnel: changed}
    if source.is_file():
        original = json.loads(source.read_text("utf-8-sig"))
        original.update(config)
        if "approved_certificate_sha256" not in config:
            original.pop("approved_certificate_sha256", None)
        updates[source] = json.dumps(original, indent=2)
    # Keep staged WireGuard material inside the ACL-protected profile.
    with tempfile.TemporaryDirectory(dir=folder) as temp:
        staged = Path(temp)
        for path, content in updates.items():
            (staged / path.name).write_text(content, encoding="utf-8")
        run([PS, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(CLIENT / "windows-gateway.ps1"),
             "-Mode", "Plan", "-TunnelConfig", str(staged / tunnel.name),
             "-GatewayConfig", str(staged / runtime.name), "-Endpoint", f"127.0.0.1:{expected['port']}"])
        release_profile(name, folder)
        installed = []
        try:
            for path in updates:
                backup = staged / (path.name + ".old")
                backup.write_bytes(path.read_bytes())
                (staged / path.name).replace(path)
                installed.append(path)
        except OSError:
            for path in reversed(installed):
                (staged / (path.name + ".old")).replace(path)
            raise
    if vault.vault_target(folder) != previous_target:
        vault.forget(previous_target)


def archive(name):
    import vpn_credentials as vault
    folder = profile_dir(name)
    target = vault.vault_target(folder)
    store = ROOT / "archived-profiles"
    if store.resolve() != ROOT.resolve() / store.name:
        raise ValueError("归档目录指向工作目录之外。")
    store.mkdir(exist_ok=True)
    dest = store / (name + "-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    if dest.exists() or dest.resolve().parent != store.resolve():
        raise ValueError("归档路径不可用。")
    release_profile(name, folder)
    source = ROOT / f"vpn-source-{name}.json"
    archived_source = folder / source.name
    if source.exists():
        if archived_source.exists():
            raise ValueError("归档配置源文件名冲突。")
        source.rename(archived_source)
    else:
        archived_source = None
    try:
        folder.rename(dest)
    except OSError:
        if archived_source:
            archived_source.rename(source)
        raise
    vault.forget(target)
    return dest


def terminal(name, mode):
    if not NAME.fullmatch(name) or not (PRIVATE / name / "profile.json").is_file():
        raise ValueError("实例不存在。")
    if mode not in ("Connect", "Stop", "Reconnect"):
        raise ValueError("操作无效。")
    restart = ""
    if mode == "Reconnect":
        restart = (f"$raw=docker exec univpn-{name}-vpn-1 vpnctl status; "
                   "$s=$raw | ConvertFrom-Json; "
                   "if (!$s.requires_restart -or $s.state -ne 'failed'){"
                   "Read-Host 'Profile state changed. Refresh before reconnecting'; exit 1}; "
                   f"& '.\\univpn.cmd' -Name '{name}' -Mode Stop; if($LASTEXITCODE){{exit 1}}; ")
        mode = "Connect"
    cmd = (f"$Host.UI.RawUI.WindowTitle='UniVPN - {name}'; "
           "docker desktop start --timeout 180; if($LASTEXITCODE){Read-Host 'Docker startup failed. Enter to close';exit 1}; "
           f"{restart}& '.\\univpn.cmd' -Name '{name}' -Mode {mode}; "
           "$code=$LASTEXITCODE; if($code){Read-Host 'Press Enter to close'}; exit $code")
    return subprocess.Popen([PS, "-NoProfile", "-Command", cmd], cwd=CLIENT, env=ENV,
                            creationflags=subprocess.CREATE_NEW_CONSOLE)
