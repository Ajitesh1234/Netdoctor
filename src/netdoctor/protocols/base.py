"""Shared plumbing for protocol probes: a bounded connection, TLS upgrade and the registry types.

Probes only ever perform the public opening exchange of a protocol. **No credentials are sent.**
"""

from __future__ import annotations

import socket
import ssl
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from ..checks.tls import tls_result_from
from ..models import TlsResult

MAX_LINE = 8192
MAX_REPLY = 65535


class ProbeError(Exception):
    """``kind`` is ``wrong_protocol`` (not this protocol) or ``server_error`` (refused by the server)."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


def wrong(message: str) -> ProbeError:
    return ProbeError("wrong_protocol", message)


@dataclass
class Outcome:
    """What a probe learned."""

    banner: str | None = None
    details: dict[str, str] = field(default_factory=dict)
    encrypted: bool | None = None
    """``False`` when the protocol can offer encryption and this server does not."""


class Session:
    """A connected socket with an overall deadline and bounded reads."""

    def __init__(self, sock: socket.socket, host: str, timeout: float, ca_bundle: str | None, path: str = "/") -> None:
        self.sock = sock
        self.host = host
        self.path = path
        self.timeout = timeout
        self.ca_bundle = ca_bundle
        self.deadline = time.monotonic() + timeout * 2
        self.buffer = b""
        self.tls: TlsResult | None = None

    def _arm(self) -> None:
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("the server was too slow to finish the exchange")
        self.sock.settimeout(min(self.timeout, remaining))

    def send(self, data: bytes) -> None:
        self._arm()
        self.sock.sendall(data)

    def recv(self) -> bytes:
        """Whatever arrives next (buffered data first). Empty only if the peer closed."""
        if self.buffer:
            data, self.buffer = self.buffer, b""
            return data
        self._arm()
        return self.sock.recv(4096)

    def _fill(self) -> None:
        self._arm()
        chunk = self.sock.recv(4096)
        if not chunk:
            raise ConnectionResetError("the server closed the connection")
        self.buffer += chunk
        if len(self.buffer) > MAX_REPLY:
            raise wrong("reply too large")

    def readline(self) -> str:
        while b"\n" not in self.buffer:
            if len(self.buffer) > MAX_LINE:
                raise wrong("line too long")
            self._fill()
        line, self.buffer = self.buffer.split(b"\n", 1)
        return line.rstrip(b"\r").decode("utf-8", "replace")

    def read(self, n: int) -> bytes:
        if not 0 <= n <= MAX_REPLY:
            raise wrong("implausible message length")
        while len(self.buffer) < n:
            self._fill()
        data, self.buffer = self.buffer[:n], self.buffer[n:]
        return data

    def start_tls(self) -> None:
        """Upgrade to TLS with full verification. A certificate failure is recorded, then raised."""
        ctx = ssl.create_default_context(cafile=self.ca_bundle)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        self._arm()
        started = time.perf_counter()
        try:
            wrapped = ctx.wrap_socket(self.sock, server_hostname=self.host)
        except OSError as exc:
            self.tls = tls_result_from(exc)
            raise
        self.tls = tls_result_from(wrapped, started=started)
        self.sock = wrapped
        self.buffer = b""


TcpProbe = Callable[[Session], Outcome]


@dataclass(frozen=True)
class UdpProbe:
    """``request()`` builds a datagram plus the state needed to check the reply."""

    request: Callable[[], tuple[bytes, object]]
    parse: Callable[[bytes, object], Outcome]


@dataclass(frozen=True)
class Protocol:
    name: str
    port: int
    description: str
    tcp: TcpProbe | None = None
    udp: UdpProbe | None = None
    implicit_tls: bool = False

    @property
    def transport(self) -> str:
        return "udp" if self.udp else "tcp"
