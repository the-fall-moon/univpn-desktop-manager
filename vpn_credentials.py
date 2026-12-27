"""Per-instance Windows Credential Manager entries and local saved-login transport."""
import base64
import hashlib
import json
from pathlib import Path
import subprocess
import sys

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


def saved_login(folder):
    import vpn_backend as vpn

    if folder.resolve() != vpn.profile_dir(folder.name).resolve():
        raise ValueError("Unknown profile")
    target = vault_target(folder)
    credential = read(target)
    if credential is None:
        return 10  # Request the standard interactive login.
    try:
        password = decode_password(credential["CredentialBlob"])
    except ValueError:
        print("Invalid saved password format. Save it again in Login Settings.", file=sys.stderr)
        return 1
    print("Using the saved VPN account for " + folder.name + ". Waiting for the gateway.", flush=True)
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding, pkcs7

    # Only an encrypted CMS envelope crosses Docker exec stdin. The peer creates
    # its one-use decryption key in anonymous memory inside the local container.
    bridge = Path(__file__).with_name("vpn_login_bridge.py").read_text("utf-8")
    args = [vpn.DOCKER, "--context", "desktop-linux", "exec", "-i", f"univpn-{folder.name}-vpn-1",
            "python3", "-c", bridge]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=vpn.ENV) as proc:
        try:
            hello = json.loads(proc.stdout.readline(16384))
            if hello["identity"] != identity(folder) or vault_target(folder) != target:
                raise ValueError("Container identity mismatch")
            certificate = x509.load_der_x509_certificate(base64.b64decode(hello["cert"], validate=True))
            payload = (credential["UserName"] + "\0" + password).encode()
            envelope = (pkcs7.PKCS7EnvelopeBuilder().set_data(payload).add_recipient(certificate)
                        .encrypt(Encoding.DER, [pkcs7.PKCS7Options.Binary]))
            proc.communicate(envelope, timeout=200)
        finally:
            if proc.poll() is None:
                proc.kill()
    return proc.returncode if proc.returncode in (0, 11) else 1


if __name__ == "__main__":
    try:
        sys.exit(saved_login(Path(sys.argv[1])))
    except Exception:
        print("Saved VPN login failed. Check the profile and saved credentials.", file=sys.stderr)
        sys.exit(1)
