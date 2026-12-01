"""Executed once inside the selected local VPN container by vpn_credentials."""
import base64
import json
import os
from pathlib import Path
import subprocess
import sys

from univpn_gateway.native_control import send


def login():
    config = json.loads(Path("/config/vpn.json").read_text())
    pub = subprocess.check_output(["wg", "show", "wg0", "public-key"], text=True).strip()
    binding = [config["gateway"].lower(), config["port"], config.get("approved_certificate_sha256", "").lower(), pub]
    fd = os.memfd_create("one-use-key")
    key = f"/proc/self/fd/{fd}"
    try:
        cert = subprocess.check_output(["openssl", "req", "-new", "-newkey", "rsa:2048", "-x509",
                                        "-nodes", "-subj", "/CN=local-vpn-login", "-days", "1",
                                        "-keyout", key, "-outform", "DER"], pass_fds=(fd,), stderr=subprocess.DEVNULL)
        print(json.dumps(dict(identity=binding, cert=base64.b64encode(cert).decode())), flush=True)
        envelope = sys.stdin.buffer.read(65536)
        if not envelope:
            return 1
        clear = subprocess.check_output(["openssl", "cms", "-decrypt", "-binary", "-inform", "DER",
                                         "-inkey", key], pass_fds=(fd,), input=envelope, stderr=subprocess.DEVNULL)
    finally:
        os.close(fd)
    username, password = clear.decode().split("\0", 1)
    state = send("status").get("state")
    if state == "awaiting_sms":
        return 11
    if state != "idle":
        return 0 if state == "authenticated" else 1
    reply = send("login", username=username, password=password)
    if reply.get("state") == "awaiting_sms":
        return 11
    return 0 if reply.get("authenticated") else 1


if __name__ == "__main__":
    try:
        sys.exit(login())
    except Exception:
        sys.exit(1)
