"""Parsing and strict validation of user-supplied targets.

Validation is a security boundary: a hostname beginning with ``-`` could otherwise be
interpreted as an option by the external ``ping``/``traceroute`` binaries.
"""

from __future__ import annotations

import codecs
import ipaddress
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from urllib.parse import urlsplit

from . import protocols

MAX_TARGETS = 500

_LABEL = re.compile(r"^[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")


_PRIVATE_SUFFIXES = (".localhost", ".localdomain", ".local", ".internal", ".lan", ".home.arpa")


def is_local_name(host: str) -> bool:
    """Names that only mean something on this network; public resolvers must not be asked about them."""
    return "." not in host or host.endswith(_PRIVATE_SUFFIXES)


class TargetError(ValueError):
    """Raised when a target string cannot be parsed or is unsafe."""


@dataclass(frozen=True)
class Target:
    raw: str
    host: str
    scheme: str | None
    port: int | None
    path: str
    is_ip: bool
    service: str | None = None
    """Protocol to check (``ssh``, ``smtp`` ...); ``None`` means the web checks."""

    @property
    def tcp_ports(self) -> list[int]:
        if self.service:
            proto = protocols.get(self.service)
            return [] if proto.udp else [self.port or proto.port]
        if self.port is not None:
            return [self.port]
        if self.scheme == "http":
            return [80]
        if self.scheme == "https":
            return [443]
        return [443, 80]

    @property
    def tls_port(self) -> int | None:
        """Port to run a TLS handshake against, or ``None`` for plain HTTP targets."""
        if self.scheme == "http" or self.service:
            return None
        return self.port or 443

    def default_port(self, scheme: str) -> int:
        return self.port or (443 if scheme == "https" else 80)


def _validate_hostname(host: str) -> str:
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise TargetError(f"invalid hostname: {host!r}") from exc
    ascii_host = ascii_host.rstrip(".")
    if not ascii_host or len(ascii_host) > 253:
        raise TargetError(f"invalid hostname length: {host!r}")
    for label in ascii_host.split("."):
        if not _LABEL.match(label):
            raise TargetError(f"invalid hostname label {label!r} in {host!r}")
    return ascii_host.lower()


def parse_target(raw: str) -> Target:
    """Parse ``example.com``, ``example.com:8443/path`` or ``https://example.com/x``."""
    text = (raw or "").strip()
    if not text:
        raise TargetError("empty target")
    if any(c.isspace() or ord(c) < 32 for c in text):
        raise TargetError(f"whitespace/control characters not allowed: {raw!r}")

    scheme: str | None = None
    if "://" in text:
        scheme = text.split("://", 1)[0].lower()
        if scheme not in ("http", "https") and not protocols.known(scheme):
            names = ", ".join(sorted(p.name for p in protocols.all_protocols()))
            raise TargetError(f"unsupported scheme {scheme!r} (use http, https or one of: {names})")
        parts = urlsplit(text)
    else:
        parts = urlsplit("//" + text)

    try:
        port = parts.port
    except ValueError as exc:
        raise TargetError(f"invalid port in {raw!r}") from exc
    if port is not None and not 1 <= port <= 65535:
        raise TargetError(f"port out of range in {raw!r}")
    if parts.username is not None or parts.password is not None:
        raise TargetError("credentials in target are not supported")

    hostname = parts.hostname
    if not hostname:
        raise TargetError(f"no hostname in {raw!r}")

    is_ip = False
    try:
        host = str(ipaddress.ip_address(hostname))
        is_ip = True
    except ValueError:
        host = _validate_hostname(hostname)

    if scheme is None and port == 80:
        scheme = "http"

    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    service: str | None = None
    if scheme is not None and scheme not in ("http", "https"):
        service, scheme = scheme, None
        if service == "tcp" and port is None:
            raise TargetError(f"tcp:// needs a port, e.g. tcp://{host}:8080")
    elif scheme is None and port is not None:
        service = protocols.protocol_for_port(port)
    return Target(raw=text, host=host, scheme=scheme, port=port, path=path, is_ip=is_ip, service=service)


MAX_LIST_BYTES = 1024 * 1024


def read_target_list(path: str) -> list[str]:
    """Targets from a text file, one per line; ``-`` reads standard input. ``#`` starts a comment."""
    name = "standard input" if path == "-" else path
    try:
        if path == "-":
            raw = sys.stdin.buffer.read(MAX_LIST_BYTES + 1)
        else:
            with open(path, "rb") as fh:
                raw = fh.read(MAX_LIST_BYTES + 1)
        if len(raw) > MAX_LIST_BYTES:
            raise TargetError(f"{name} is too large to be a target list")
        utf16 = raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))  # PowerShell's ">"
        text = raw.decode("utf-16" if utf16 else "utf-8-sig")
    except (OSError, UnicodeError) as exc:
        raise TargetError(f"cannot read targets from {name}: {exc}") from exc
    # a "#" inside a URL is part of it; one that starts a word starts a comment
    found = (re.sub(r"(^|\s)#.*", "", line).strip() for line in text.splitlines())
    return [line for line in found if line]


def parse_targets(raw: Iterable[str]) -> list[Target]:
    """Parse and validate a batch of targets; enforces :data:`MAX_TARGETS`."""
    items = list(raw)
    if not items:
        raise TargetError("no targets given")
    if len(items) > MAX_TARGETS:
        raise TargetError(f"too many targets ({len(items)}); the limit is {MAX_TARGETS}")
    return [parse_target(t) for t in items]
