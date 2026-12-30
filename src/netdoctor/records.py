"""Minimal DNS record lookups (TXT, MX, CAA, DS, A) for the security audit, stdlib only."""

from __future__ import annotations

import ipaddress
import secrets
import socket
import struct
from dataclasses import dataclass, field

from . import activity
from .checks.util import deadline

A, MX, TXT, DS, CAA = 1, 15, 16, 43, 257


@dataclass
class Answer:
    rcode: int
    authenticated: bool
    """The resolver validated the answer with DNSSEC (``AD`` flag)."""
    values: list[str] = field(default_factory=list)


def _build(name: str, rtype: int, qid: int) -> bytes:
    qname = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise ValueError(f"invalid DNS label: {label!r}")
        qname += bytes([len(raw)]) + raw
    # RD + AD requests validation status; the OPT record allows larger replies and sets DNSSEC OK
    header = struct.pack("!HHHHHH", qid, 0x0120, 1, 0, 0, 1)
    opt = b"\x00" + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    return header + qname + b"\x00" + struct.pack("!HH", rtype, 1) + opt


def _name(data: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly compressed name -> ``(name, offset after it)``."""
    labels: list[str] = []
    end = None
    for _ in range(128):  # guard against pointer loops
        length = data[offset]
        if length & 0xC0 == 0xC0:
            end = offset + 2 if end is None else end
            offset = struct.unpack_from("!H", data, offset)[0] & 0x3FFF
        elif length == 0:
            return ".".join(labels), offset + 1 if end is None else end
        else:
            labels.append(data[offset + 1 : offset + 1 + length].decode("ascii", "replace"))
            offset += 1 + length
    raise ValueError("name too long")


def _value(data: bytes, offset: int, length: int, rtype: int) -> str:
    raw = data[offset : offset + length]
    if rtype == TXT:
        parts, i = [], 0
        while i < len(raw):
            parts.append(raw[i + 1 : i + 1 + raw[i]])
            i += 1 + raw[i]
        return b"".join(parts).decode("utf-8", "replace")
    if rtype == MX:
        return f"{struct.unpack_from('!H', data, offset)[0]} {_name(data, offset + 2)[0]}"
    if rtype == CAA:
        tag = raw[2 : 2 + raw[1]].decode("ascii", "replace")
        return f"{tag} {raw[2 + raw[1] :].decode('utf-8', 'replace')}"
    if rtype == A and length == 4:
        return socket.inet_ntoa(raw)
    return raw.hex()


def parse(data: bytes, qid: int, rtype: int) -> Answer:
    rid, flags, qd, an = struct.unpack_from("!HHHH", data, 0)
    if rid != qid or not flags & 0x8000:
        raise ValueError("not a reply to our query")
    offset = 12
    for _ in range(qd):
        offset = _name(data, offset)[1] + 4
    values: list[str] = []
    for _ in range(an):
        offset = _name(data, offset)[1]
        found, _cls, _ttl, length = struct.unpack_from("!HHIH", data, offset)
        offset += 10
        if offset + length > len(data):
            raise ValueError("truncated record")
        if found == rtype:
            values.append(_value(data, offset, length, rtype))
        offset += length
    return Answer(flags & 0x000F, bool(flags & 0x0020), values)


def _exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("resolver closed the connection")
        data += chunk
    return data


def query(server: str, name: str, rtype: int, timeout: float, port: int = 53) -> Answer:
    """Ask ``server`` over UDP, repeating over TCP if the reply was truncated.

    Raises ``OSError`` or ``ValueError`` when there is no usable reply.
    """
    family = socket.AF_INET6 if ipaddress.ip_address(server).version == 6 else socket.AF_INET
    activity.note("query", name=name, type=rtype, server=server)
    qid = secrets.randbits(16)
    packet = _build(name, rtype, qid)
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((server, port))
            sock.send(packet)
            data = sock.recv(4096)
        if len(data) >= 4 and data[2] & 0x02:  # TC: truncated
            with socket.create_connection((server, port), timeout=timeout) as tcp, deadline(tcp, timeout * 2):
                tcp.sendall(struct.pack("!H", len(packet)) + packet)
                data = _exact(tcp, struct.unpack("!H", _exact(tcp, 2))[0])
        return parse(data, qid, rtype)
    except (IndexError, struct.error) as exc:
        raise ValueError(f"malformed DNS reply: {exc}") from exc
