"""Merge connected profiles into the current user's Windows proxy bypass list."""
import ctypes
import ipaddress
import json
import msvcrt
import sys
import winreg

if getattr(sys, "frozen", False) or "--native" in sys.argv:
    import vpn_native as vpn
else:
    import vpn_backend as vpn

INTERNET = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
DISABLED = "proxy-bypass.disabled"


def enabled(name):
    return not (vpn.PRIVATE / name / DISABLED).exists()


def set_enabled(name, value):
    marker = vpn.profile_dir(name) / DISABLED
    if value:
        marker.unlink(missing_ok=True)
    else:
        marker.touch()


def patterns(targets):
    """Windows proxy exceptions use host globs, not CIDR notation."""
    for target in targets:
        net = ipaddress.IPv4Network(target)
        if not net.prefixlen:
            raise ValueError("不能为默认路由绕过代理")
        octets = (net.prefixlen + 7) // 8
        # Split a partial octet instead of widening the bypass to a larger network.
        for part in net.subnets(new_prefix=octets * 8):
            address = str(part.network_address)
            yield address if octets == 4 else ".".join(address.split(".")[:octets]) + ".*"


def merge(current, previous, wanted):
    """Remove only our own additions, retaining other entries and their formatting."""
    parts = current.split(";") if current else []
    owned = set(previous)
    kept = []
    for part in reversed(parts):
        if part in owned:
            owned.remove(part)
        else:
            kept.append(part)
    kept.reverse()
    existing = {part.strip() for part in kept}
    def covered(rule):
        # A user's wider exception (e.g. 10.*) must never become ours.
        fields = rule.split(".")
        return rule in existing or "*" in existing or any(
            ".".join(fields[:i]) + ".*" in existing for i in range(1, len(fields)))

    added = sorted(rule for rule in set(wanted) if not covered(rule))
    if kept and kept[-1] == "":
        kept[-1:-1] = added
    else:
        kept.extend(added)
    return ";".join(kept), added


def notify_windows():
    # INTERNET_OPTION_SETTINGS_CHANGED, INTERNET_OPTION_REFRESH
    for option in (39, 37):
        if not ctypes.windll.wininet.InternetSetOptionW(None, option, None, 0):
            raise ctypes.WinError()


def read_override(key):
    try:
        value, kind = winreg.QueryValueEx(key, "ProxyOverride")
    except FileNotFoundError:
        return None
    if kind != winreg.REG_SZ:
        raise ValueError("系统代理例外格式异常，未修改")
    return value


def reconcile(rows, states):
    path = vpn.PRIVATE / ".proxy-bypass.json"
    old = json.loads(path.read_text("utf-8")) if path.exists() else {}
    active = {}
    for name, row in rows.items():
        if not enabled(name):
            continue
        if states[name] == "已连接":
            active[name] = sorted(set(patterns(row["targets"])))
        elif states[name] == "状态未知" and name in old.get("active", {}):
            active[name] = old["active"][name]
    if not active and not old:
        return
    wanted = {rule for rules in active.values() for rule in rules}
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, INTERNET, 0,
                        winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        current = read_override(key)
        updated, added = merge(current, old.get("added", []), wanted)
        absent = current is None or (old.get("absent", False) and current != "")
        if not updated and absent:
            updated = None
        record = dict(active=active, added=added, absent=absent)
        if updated == current and record == old:
            return
        # Prepare the ownership record before changing the registry. Never save
        # Clash's entire list or replay an old snapshot over the user's edits.
        temp = path.with_suffix(".tmp")
        temp.write_text(json.dumps(record), "utf-8")
        try:
            if updated != current:
                if read_override(key) != current:
                    raise RuntimeError("系统代理设置已变化，请刷新重试")
                if updated is None:
                    winreg.DeleteValue(key, "ProxyOverride")
                else:
                    winreg.SetValueEx(key, "ProxyOverride", 0, winreg.REG_SZ, updated)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)
        if not active:
            path.unlink()
        if updated != current:
            notify_windows()


def refresh(rows):
    """Serialize GUI and launcher snapshots, including the status read."""
    if not vpn.PRIVATE.is_dir():
        return vpn.status(rows), ""
    states = None
    try:
        with (vpn.PRIVATE / ".proxy-bypass.lock").open("a+b") as lock:
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
            states = vpn.status(rows)
            reconcile(rows, states)
    except Exception as exc:
        if states is None:
            raise
        return states, f"代理例外同步失败：{exc}"
    return states, ""


if __name__ == "__main__":
    _, error = refresh(vpn.profiles())
    if error:
        sys.exit(error)
