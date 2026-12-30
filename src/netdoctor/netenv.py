"""Facts about the machine NetDoctor runs on. Needed so local gaps are never blamed on a site."""

from __future__ import annotations

import socket

from .activity import unrecorded

_PROBE_ADDRESS = {socket.AF_INET: "1.1.1.1", socket.AF_INET6: "2606:4700:4700::1111"}


def has_route(family: socket.AddressFamily) -> bool:
    """True if this machine has a route to the public internet for ``family``.

    ``connect`` on a UDP socket only asks the kernel to choose a route; **no packet is sent**.
    """
    try:
        with unrecorded(), socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.connect((_PROBE_ADDRESS[family], 53))
    except OSError:
        return False
    return True
