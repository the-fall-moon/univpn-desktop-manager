"""Full 0.4.0: keep the native engine's forwarding guard local to its VPN interface."""
from pathlib import Path

from univpn_gateway import image_entrypoint, native_service


def interface_up(config):
    # A TUN interface can have operstate "unknown" even when IFF_UP is set.
    flags = Path("/sys/class/net") / config["vpn_interface"] / "flags"
    try:
        return bool(int(flags.read_text().strip(), 0) & 1)
    except (OSError, ValueError):
        return False


if __name__ == "__main__":
    # NativeAuth.health still checks the engine, authentication, and tunnel
    # acknowledgement. Only its final SSH callback changes.
    native_service.probe = interface_up
    raise SystemExit(image_entrypoint.main())
