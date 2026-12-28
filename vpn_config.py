"""Network configuration validation for native and imported profiles."""
import ipaddress
import os
from pathlib import Path
import re

NAME = re.compile(r"[a-z][a-z0-9-]{0,23}")


def normalize_pin(value):
    """Accept common byte-separated SHA-256 displays, never a partial digest."""
    value = value.strip()
    if re.fullmatch(r"(?:[0-9a-fA-F]{2}[:\s-]+){31}[0-9a-fA-F]{2}", value):
        value = re.sub(r"[:\s-]+", "", value)
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError("请填写独立核对过的服务器证书 SHA-256，需完整的 64 位十六进制字符。")
    return value.lower()


def network_config(name, gateway, targets, pin, *, editing=False, directory):
    reserved = os.path.isreserved(name) if hasattr(os.path, "isreserved") else Path(name).is_reserved()
    if not NAME.fullmatch(name) or reserved:
        raise ValueError("实例名须以小写字母开头，限 24 位小写字母、数字或连字符。")
    if not editing and (directory / name).exists():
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
    config = dict(gateway=host, port=port, allowed_cidrs=list(map(str, nets)))
    if pin:
        config["approved_certificate_sha256"] = normalize_pin(pin)
    return config
