"""Keep probes on the public internet.

Programs that take targets from someone else (a web form, a chat bot, an AI agent) must not be
usable to look inside their own network. With ``public_only`` every connection resolves the name
once, checks **every** address, and connects to an address that passed - so a redirect or a DNS
answer that changes between check and use cannot slip through.
"""

from __future__ import annotations

import http.client
import ipaddress
import socket
import ssl

_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
# reachable only from inside, although Python calls them global
_INTERNAL = (
    ipaddress.ip_network("168.63.129.16/32"),  # Azure platform endpoint
    ipaddress.ip_network("192.0.0.0/24"),  # includes Oracle Cloud metadata
    ipaddress.ip_network("fec0::/10"),  # old site-local
    ipaddress.ip_network("::/96"),  # old IPv4-compatible form
)


class BlockedTargetError(OSError):
    """The target is private or local and ``public_only`` is on."""


def is_public(address: str) -> bool:
    """True only for globally routable unicast addresses."""
    addr = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_public(str(addr.ipv4_mapped))
        if addr.sixtofour is not None or addr.teredo is not None or any(addr in net for net in _NAT64):
            return False  # these carry an IPv4 address inside, which may be private
    if any(addr in net for net in _INTERNAL):
        return False
    special = addr.is_multicast or addr.is_loopback or addr.is_link_local or addr.is_unspecified
    return addr.is_global and not special


def refusal(host: str) -> BlockedTargetError:
    return BlockedTargetError(f"'{host}' is a private or local address, and testing those is turned off")


def resolve_public(host: str, port: int) -> list[str]:
    """Every address of ``host``; raises :class:`BlockedTargetError` unless all of them are public."""
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    if not addresses or not all(is_public(a) for a in addresses):
        raise refusal(host)
    return addresses


def create_connection(host: str, port: int, timeout: float | None, public_only: bool = False) -> socket.socket:
    """:func:`socket.create_connection` that can be limited to public addresses."""
    if not public_only:
        return socket.create_connection((host, port), timeout=timeout)
    last: OSError | None = None
    for address in resolve_public(host, port)[:4]:
        try:
            return socket.create_connection((address, port), timeout=timeout)
        except OSError as exc:
            last = exc
    raise last or OSError("no addresses to connect to")


class _HTTPConnection(http.client.HTTPConnection):
    public_only = False

    def connect(self) -> None:
        self.sock = create_connection(self.host, self.port, self.timeout, self.public_only)


class _HTTPSConnection(http.client.HTTPSConnection):
    public_only = False

    def __init__(self, host: str, port: int, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._tls = context

    def connect(self) -> None:
        sock = create_connection(self.host, self.port, self.timeout, self.public_only)
        try:
            self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def http_connection(
    host: str, port: int, timeout: float, context: ssl.SSLContext | None, public_only: bool
) -> http.client.HTTPConnection:
    """An HTTP (``context=None``) or HTTPS connection that honours ``public_only``."""
    conn: _HTTPConnection | _HTTPSConnection
    conn = _HTTPConnection(host, port, timeout=timeout) if context is None else _HTTPSConnection(host, port, timeout, context)  # fmt: skip
    conn.public_only = public_only
    return conn
