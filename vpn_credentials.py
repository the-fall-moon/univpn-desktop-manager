"""Windows Credential Manager operations and legacy profile identity for import."""
import hashlib
import json

from win32ctypes.pywin32 import pywintypes, win32cred


def identity(folder):
    config = json.loads((folder / "vpn.json").read_text("utf-8-sig"))
    # The Windows peer's public key identifies this instance even if its name is reused.
    lines = (folder / f"univpn-{folder.name}.conf").read_text("utf-8-sig").splitlines()
    public, = [line.partition("=")[2].strip() for line in lines if line.startswith("PublicKey ")]
    return [config["gateway"].lower(), config["port"], config.get("approved_certificate_sha256", "").lower(), public]


def vault_target(folder):
    binding = json.dumps(identity(folder), separators=(",", ":")).encode()
    return f"UniVPN Gateway/{folder.name}/{hashlib.sha256(binding).hexdigest()}"


def read(target):
    try:
        return win32cred.CredRead(target, win32cred.CRED_TYPE_GENERIC)
    except pywintypes.error as exc:
        if exc.winerror != 1168:
            raise
        return None


def save(target, username, password):
    if not username.strip() or not password or "\0" in username + password:
        raise ValueError("请输入 VPN 账号和密码。")
    win32cred.CredWrite(dict(Type=win32cred.CRED_TYPE_GENERIC, TargetName=target,
                             UserName=username.strip(), CredentialBlob=password,
                             Persist=win32cred.CRED_PERSIST_LOCAL_MACHINE))


def forget(target):
    try:
        win32cred.CredDelete(target, win32cred.CRED_TYPE_GENERIC)
    except pywintypes.error as exc:
        if exc.winerror != 1168:
            raise


def decode_password(blob):
    password = blob.decode("utf-16-le")
    # Early versions gave UTF-16LE bytes to CredWrite, which encoded them
    # a second time. Only the alternating ASCII/NUL pattern is unambiguous.
    if "\0" in password:
        if (not password.isascii() or len(password) % 2
                or password[1::2] != "\0" * (len(password) // 2)
                or "\0" in password[::2]):
            raise ValueError("Invalid stored password format")
        password = password[::2]
    if not password or len(password.encode("utf-8")) >= 128:
        raise ValueError("Invalid native password size")
    return password
