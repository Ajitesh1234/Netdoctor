"""The scope file: which hosts an engagement allows NetDoctor to touch.

One entry per line: a host name, ``*.domain`` (its subdomains, not the domain itself), an IP address or a
network in CIDR form. ``!`` in front excludes, and an exclusion always wins. ``#`` starts a comment.

A target is inside the scope if its name is listed, or if every address it has is in a listed network.
An excluded name is matched by name only: to keep a machine out however it is reached, exclude its address.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Union

from .target import TargetError, _validate_hostname, read_target_list

_Network = Union[ipaddress.IPv4Network, ipaddress.IPv6Network]
_Address = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


class ScopeError(ValueError):
    """The scope file cannot be read, or an entry could mean something other than what was intended."""


def _normal(host: str) -> str:
    host = host.strip().rstrip(".").lower()
    try:
        return host.encode("idna").decode("ascii")
    except UnicodeError:
        return host


def _address(text: str) -> _Address | None:
    try:
        return ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        return None


def _disguises(address: _Address) -> list[_Address]:
    """The address, plus any IPv4 address a connection to it would really reach."""
    found = [address]
    if isinstance(address, ipaddress.IPv6Address):
        inside = [address.ipv4_mapped, address.sixtofour]
        if address in _NAT64:
            inside.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
        found += [a for a in inside if a is not None]
    return found


@dataclass(frozen=True)
class _Entries:
    names: frozenset[str]
    suffixes: tuple[str, ...]
    networks: tuple[_Network, ...]

    def has_name(self, host: str) -> bool:
        return host in self.names or any(host.endswith(suffix) for suffix in self.suffixes)

    def has_address(self, address: _Address) -> bool:
        return any(address in network for network in self.networks)


def _entries(lines: list[str]) -> _Entries:
    names: set[str] = set()
    suffixes: list[str] = []
    networks: list[_Network] = []
    for line in lines:
        try:
            networks.append(ipaddress.ip_network(line))  # strict: 10.0.0.5/8 is more likely a typo than /8
            continue
        except ValueError as exc:
            if "/" in line or "host bits" in str(exc):
                raise ScopeError(f"scope entry {line!r}: {exc}") from exc
        wildcard = line.startswith("*.")
        name = line[2:] if wildcard else line
        try:
            name = _validate_hostname(name).lower()
        except TargetError as exc:
            raise ScopeError(f"scope entry {line!r} is not a host name, address or network") from exc
        last = name.rsplit(".", 1)[-1]
        if re.fullmatch(r"[0-9]+", last):
            raise ScopeError(f"scope entry {line!r} looks like an incomplete address")
        # 10.0.0.5-10 and 10.0.0.x are valid as names, and as names they would exclude nothing
        if re.match(r"[0-9]+\.", name) and not re.fullmatch(r"[a-z]{2,}|xn--[a-z0-9-]+", last):
            raise ScopeError(f"scope entry {line!r} looks like a mistyped address or range (use 10.0.0.0/29 form)")
        if wildcard:
            suffixes.append("." + name)
        else:
            names.add(name)
    return _Entries(frozenset(names), tuple(suffixes), tuple(networks))


@dataclass(frozen=True)
class Scope:
    included: _Entries
    excluded: _Entries
    source: str = ""

    @classmethod
    def load(cls, path: str) -> Scope:
        try:
            lines = read_target_list(path)
        except TargetError as exc:
            raise ScopeError(f"cannot use the scope file: {exc}") from exc
        allow = [line for line in lines if not line.startswith("!")]
        if not allow:
            raise ScopeError(f"the scope file {path} allows nothing")
        deny = [line[1:].strip() for line in lines if line.startswith("!")]
        return cls(_entries(allow), _entries(deny), path)

    @property
    def has_networks(self) -> bool:
        """Whether an unlisted name could be inside the scope, by where it points."""
        return bool(self.included.networks)

    def excludes(self, host: str) -> bool:
        address = _address(host)
        if address is not None:
            return any(self.excluded.has_address(a) for a in _disguises(address))
        return self.excluded.has_name(_normal(host))

    def names(self, host: str) -> bool:
        """Is this name itself listed (and not excluded)?"""
        return _address(host) is None and not self.excludes(host) and self.included.has_name(_normal(host))

    def allows(self, host: str, address: str) -> bool:
        """May NetDoctor connect to ``address`` when asked to reach ``host``?"""
        ip = _address(address)
        if ip is None or self.excludes(host) or self.excludes(address):
            return False
        mapped = ip.ipv4_mapped if isinstance(ip, ipaddress.IPv6Address) else None
        return self.names(host) or self.included.has_address(mapped or ip)
