"""Check whether an address really serves a host name, by verifying its TLS certificate.

Used when resolvers disagree. CDNs legitimately answer with different addresses, but only a
server entitled to the name can present a certificate for it.
"""

from __future__ import annotations

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor

VALID, INVALID, UNREACHABLE = "valid", "invalid", "unreachable"
MAX_VERIFY = 8


def verify_address(host: str, address: str, port: int, timeout: float, ca_bundle: str | None = None) -> str:
    ctx = ssl.create_default_context(cafile=ca_bundle)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        with (
            socket.create_connection((address, port), timeout=timeout) as sock,
            ctx.wrap_socket(sock, server_hostname=host),
        ):
            return VALID
    except ssl.SSLCertVerificationError:
        return INVALID
    except (OSError, ValueError):
        return UNREACHABLE


def verify_addresses(
    host: str, addresses: list[str], port: int, timeout: float, ca_bundle: str | None = None
) -> dict[str, str]:
    chosen = list(dict.fromkeys(addresses))[:MAX_VERIFY]
    if not chosen:
        return {}
    with ThreadPoolExecutor(max_workers=len(chosen)) as pool:
        results = pool.map(lambda a: verify_address(host, a, port, timeout, ca_bundle), chosen)
        return dict(zip(chosen, results))
