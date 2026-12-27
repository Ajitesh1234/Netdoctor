"""Protocol registry and the engine that runs a probe.

Adding a protocol means writing one function and one :class:`~.base.Protocol` line below.
"""

from __future__ import annotations

import logging
import socket
import ssl
import time
from struct import error as struct_error

from ..checks.util import classify_exception, ms, short_error
from ..models import ServiceResult
from . import data, mail, remote, udp
from .base import Outcome, ProbeError, Protocol, Session

log = logging.getLogger(__name__)

_ALL = (
    Protocol("ssh", 22, "Secure shell", tcp=remote.ssh),
    Protocol("ftp", 21, "File transfer (checks AUTH TLS)", tcp=mail.ftp),
    Protocol("ftps", 990, "File transfer over TLS", tcp=mail.ftp, implicit_tls=True),
    Protocol("smtp", 25, "Mail delivery (checks STARTTLS)", tcp=mail.smtp),
    Protocol("submission", 587, "Mail sending (checks STARTTLS)", tcp=mail.smtp),
    Protocol("smtps", 465, "Mail sending over TLS", tcp=mail.smtp, implicit_tls=True),
    Protocol("imap", 143, "Mailbox access (checks STARTTLS)", tcp=mail.imap),
    Protocol("imaps", 993, "Mailbox access over TLS", tcp=mail.imap, implicit_tls=True),
    Protocol("pop3", 110, "Mail download (checks STLS)", tcp=mail.pop3),
    Protocol("pop3s", 995, "Mail download over TLS", tcp=mail.pop3, implicit_tls=True),
    Protocol("redis", 6379, "Redis / Valkey", tcp=data.redis),
    Protocol("rediss", 6380, "Redis over TLS", tcp=data.redis, implicit_tls=True),
    Protocol("memcached", 11211, "Memcached", tcp=data.memcached),
    Protocol("mysql", 3306, "MySQL / MariaDB", tcp=data.mysql),
    Protocol("postgres", 5432, "PostgreSQL (checks TLS)", tcp=data.postgres),
    Protocol("mongodb", 27017, "MongoDB", tcp=data.mongodb),
    Protocol("mqtt", 1883, "IoT messaging", tcp=data.mqtt),
    Protocol("mqtts", 8883, "IoT messaging over TLS", tcp=data.mqtt, implicit_tls=True),
    Protocol("amqp", 5672, "Message queue (RabbitMQ)", tcp=data.amqp),
    Protocol("ldap", 389, "Directory", tcp=remote.ldap),
    Protocol("ldaps", 636, "Directory over TLS", tcp=remote.ldap, implicit_tls=True),
    Protocol("rdp", 3389, "Windows Remote Desktop", tcp=remote.rdp),
    Protocol("smb", 445, "Windows file sharing", tcp=remote.smb),
    Protocol("xmpp", 5222, "Chat (XMPP)", tcp=remote.xmpp),
    Protocol("ws", 80, "WebSocket", tcp=remote.websocket),
    Protocol("wss", 443, "WebSocket over TLS", tcp=remote.websocket, implicit_tls=True),
    Protocol("tls", 443, "Any TLS service (certificate only)", tcp=remote.plain, implicit_tls=True),
    Protocol("tcp", 0, "Any TCP port (connect only)", tcp=remote.plain),
    Protocol("dns", 53, "DNS server", udp=udp.DNS),
    Protocol("ntp", 123, "Time server (also checks your clock)", udp=udp.NTP),
    Protocol("stun", 3478, "STUN for calls (shows your public address)", udp=udp.STUN),
    Protocol("quic", 443, "QUIC, the transport of HTTP/3", udp=udp.QUIC),
    Protocol("sip", 5060, "Internet telephony (SIP)", udp=udp.SIP),
)
_BY_NAME = {p.name: p for p in _ALL}
UDP_ATTEMPTS = 3


def all_protocols() -> tuple[Protocol, ...]:
    return _ALL


def get(name: str) -> Protocol:
    return _BY_NAME[name]


def known(name: str) -> bool:
    return name in _BY_NAME


def protocol_for_port(port: int) -> str | None:
    """The protocol conventionally on ``port`` (never for web ports, which keep the web checks)."""
    for p in _ALL:
        if p.port == port and port not in (0, 80, 443):
            return p.name
    return None


def _failure(proto: Protocol, address: str, port: int, kind: str, error: str) -> ServiceResult:
    return ServiceResult(proto.name, False, address, port, proto.transport, error=error, error_kind=kind)


def _probe_tcp(
    proto: Protocol, host: str, address: str, port: int, timeout: float, ca: str | None, path: str
) -> ServiceResult:
    started = time.perf_counter()
    try:
        sock = socket.create_connection((address, port), timeout=timeout)
    except OSError as exc:
        return _failure(proto, address, port, "connect_" + classify_exception(exc), short_error(exc))
    connect_ms = ms(time.perf_counter() - started)
    session = Session(sock, host, timeout, ca, path)
    result = ServiceResult(proto.name, False, address, port, "tcp", connect_ms=connect_ms)
    if proto.tcp is None:
        raise ValueError(f"{proto.name} is not a TCP protocol")
    try:
        if proto.implicit_tls:
            session.start_tls()
        outcome: Outcome = proto.tcp(session)
        result.ok = True
        result.banner, result.details, result.encrypted = outcome.banner, outcome.details, outcome.encrypted
        if proto.implicit_tls:
            result.encrypted = True
    except ProbeError as exc:
        result.error, result.error_kind = str(exc), exc.kind
    except ssl.SSLError as exc:
        kind = classify_exception(exc)
        result.error, result.error_kind = short_error(exc), "tls_error" if kind != "reset" else kind
    except (OSError, UnicodeError) as exc:
        result.error, result.error_kind = short_error(exc), classify_exception(exc)
    finally:
        session.sock.close()
    result.response_ms = ms(time.perf_counter() - started)
    result.tls = session.tls
    if result.tls:
        result.tls.port = port
    return result


def _probe_udp(proto: Protocol, address: str, port: int, timeout: float) -> ServiceResult:
    if proto.udp is None:
        raise ValueError(f"{proto.name} is not a UDP protocol")
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    error: tuple[str, str] = ("timeout", "no reply")
    for attempt in range(UDP_ATTEMPTS):  # UDP loses packets; one silent try proves nothing
        started = time.perf_counter()
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as sock:
                sock.settimeout(timeout / UDP_ATTEMPTS)
                sock.connect((address, port))
                request, state = proto.udp.request()
                sock.send(request)
                reply = sock.recv(4096)
            outcome = proto.udp.parse(reply, state)
        except ProbeError as exc:
            return _failure(proto, address, port, exc.kind, str(exc))
        except socket.timeout:
            continue
        except ConnectionError as exc:  # ICMP "port unreachable"
            return _failure(proto, address, port, "refused", short_error(exc))
        except (OSError, struct_error, ValueError, IndexError) as exc:
            return _failure(proto, address, port, classify_exception(exc), short_error(exc))
        result = ServiceResult(proto.name, True, address, port, "udp", response_ms=ms(time.perf_counter() - started))
        result.banner, result.details = outcome.banner, outcome.details
        if attempt:
            result.details["lost_requests"] = str(attempt)
        return result
    return _failure(proto, address, port, *error)


def probe(
    name: str, host: str, addresses: list[str], port: int, timeout: float, ca_bundle: str | None = None, path: str = "/"
) -> ServiceResult:
    """Run protocol ``name`` against the first of ``addresses`` that answers."""
    proto = _BY_NAME[name]
    result = None
    for address in addresses:
        if proto.udp:
            result = _probe_udp(proto, address, port, timeout)
        else:
            result = _probe_tcp(proto, host, address, port, timeout, ca_bundle, path)
        if result.ok or result.error_kind in ("wrong_protocol", "server_error"):
            break
    return result or _failure(proto, "?", port, "error", "no address to probe")
