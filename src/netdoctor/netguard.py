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
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .checks.util import connect_tcp

if TYPE_CHECKING:
    from .scope import Scope

_NAT64 = (ipaddress.ip_network("64:ff9b::/96"), ipaddress.ip_network("64:ff9b:1::/48"))
# reachable only from inside, although Python calls them global
_INTERNAL = (
    ipaddress.ip_network("168.63.129.16/32"),  # Azure platform endpoint
    ipaddress.ip_network("192.0.0.0/24"),  # includes Oracle Cloud metadata
    ipaddress.ip_network("fec0::/10"),  # old site-local
    ipaddress.ip_network("::/96"),  # old IPv4-compatible form
)


class BlockedTargetError(OSError):
    """This target may not be tested: it is private while ``public_only`` is on, or outside the scope."""


class OutOfScopeError(BlockedTargetError):
    """The target is not allowed by the scope file."""


class ThirdPartyError(BlockedTargetError):
    """Another host than the one asked for, while contacting third parties is turned off."""


def _host_key(host: str) -> str:
    return host.split("%", 1)[0].rstrip(".").lower()


def _is_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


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


def blocked_kind(exc: BaseException) -> str | None:
    """The ``error_kind`` of a connection that was not allowed, or ``None`` for any other failure."""
    if isinstance(exc, OutOfScopeError):
        return "out_of_scope"
    if isinstance(exc, ThirdPartyError):
        return "third_party"
    return "blocked" if isinstance(exc, BlockedTargetError) else None


@dataclass(frozen=True)
class Limits:
    """What may be contacted. Checked for every address, each time a name is turned into one."""

    public_only: bool = False
    scope: Scope | None = None
    target: str = ""
    """The host that was asked for, as typed."""
    third_party: bool = True

    def __bool__(self) -> bool:
        return self.public_only or self.scope is not None or not self.third_party

    def _is_target(self, host: str) -> bool:
        return bool(self.target) and _host_key(host) == _host_key(self.target)

    def _elsewhere(self, host: str) -> bool:
        """A third party. With a scope, the scope file says who may be contacted instead."""
        return self.scope is None and not self.third_party and bool(self.target) and not self._is_target(host)

    def may_resolve(self, host: str) -> bool:
        """May the name be looked up at all? A server can choose the name in a redirect, and the lookup
        alone tells whoever runs that name's DNS, so only names that were typed or listed are asked."""
        if self.scope is None:
            return not self._elsewhere(host) or _is_address(host)
        if self.scope.excludes(host):
            return False
        if _is_address(host) or self.scope.names(host):
            return True
        return self._is_target(host) and self.scope.has_networks

    def permits(self, host: str, address: str) -> bool:
        if (self.public_only and not is_public(address)) or self._elsewhere(host):
            return False
        return self.scope is None or self.scope.allows(host, address)

    def refusal(self, host: str, addresses: Iterable[str] = ()) -> BlockedTargetError:
        if self._elsewhere(host):
            return ThirdPartyError(f"'{host}' is a third party, and contacting those is turned off")
        if self.scope is None or (self.public_only and not all(is_public(a) for a in addresses)):
            return BlockedTargetError(f"'{host}' is a private or local address, and testing those is turned off")
        return OutOfScopeError(f"'{host}' is not in the scope file, so it was not contacted")

    def check(self, host: str, addresses: list[str]) -> None:
        """One address that is not allowed refuses the whole name: nothing says which would be used."""
        if self and (not addresses or not all(self.permits(host, a) for a in addresses)):
            raise self.refusal(host, addresses)


UNLIMITED = Limits()


def resolve_allowed(host: str, port: int, limits: Limits) -> list[str]:
    """Every address of ``host``; raises :class:`BlockedTargetError` unless all of them are allowed."""
    if not limits.may_resolve(host):
        raise limits.refusal(host)  # not even a DNS lookup
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = list(dict.fromkeys(str(info[4][0]) for info in infos))
    limits.check(host, addresses)
    return addresses


def create_connection(host: str, port: int, timeout: float | None, limits: Limits = UNLIMITED) -> socket.socket:
    """:func:`socket.create_connection` that stays within ``limits``."""
    if not limits:
        return connect_tcp((host, port), timeout)
    last: OSError | None = None
    for address in resolve_allowed(host, port, limits)[:4]:
        try:
            return connect_tcp((address, port), timeout)  # the checked address, not the name again
        except OSError as exc:
            last = exc
    raise last or OSError("no addresses to connect to")


class _HTTPConnection(http.client.HTTPConnection):
    limits = UNLIMITED

    def connect(self) -> None:
        self.sock = create_connection(self.host, self.port, self.timeout, self.limits)


class _HTTPSConnection(http.client.HTTPSConnection):
    limits = UNLIMITED

    def __init__(self, host: str, port: int, timeout: float, context: ssl.SSLContext) -> None:
        super().__init__(host, port, timeout=timeout, context=context)
        self._tls = context

    def connect(self) -> None:
        sock = create_connection(self.host, self.port, self.timeout, self.limits)
        try:
            self.sock = self._tls.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def http_connection(
    host: str, port: int, timeout: float, context: ssl.SSLContext | None, limits: Limits = UNLIMITED
) -> http.client.HTTPConnection:
    """An HTTP (``context=None``) or HTTPS connection that stays within ``limits``."""
    conn: _HTTPConnection | _HTTPSConnection
    conn = _HTTPConnection(host, port, timeout=timeout) if context is None else _HTTPSConnection(host, port, timeout, context)  # fmt: skip
    conn.limits = limits
    return conn
