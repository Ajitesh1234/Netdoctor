"""Remote access, directories, chat, file sharing and WebSocket."""

from __future__ import annotations

import base64
import hashlib
import os
import struct
from xml.sax.saxutils import quoteattr  # nosec B406 - only escapes our own output; nothing is parsed

from .base import Outcome, ProbeError, Session, wrong

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


def ssh(s: Session) -> Outcome:
    for _ in range(20):  # servers may send other lines before the version string
        line = s.readline()
        if line.startswith("SSH-"):
            software = line.split("-", 2)[-1]
            return Outcome(line[:200], {"software": software[:100]})
    raise wrong("no SSH version string")


def rdp(s: Session) -> Outcome:
    s.send(bytes.fromhex("030000130ee000000000000100080003000000"))
    header = s.read(4)
    length = int.from_bytes(header[2:4], "big")
    if header[:2] != b"\x03\x00" or not 11 <= length <= 1024:
        raise wrong("not an RDP reply")
    body = s.read(length - 4)
    if body[1] & 0xF0 != 0xD0:
        raise wrong("not an RDP connection confirm")
    return Outcome(None)


def ldap(s: Session) -> Outcome:
    s.send(bytes.fromhex("300c020101600702010304008000"))  # anonymous bind, message id 1
    head = s.read(2)
    if head[0] != 0x30:
        raise wrong("not an LDAP reply")
    size = head[1]
    if size & 0x80:
        size = int.from_bytes(s.read(size & 0x7F), "big")
    body = s.read(size)
    if len(body) < 4 or body[:3] != b"\x02\x01\x01" or body[3] != 0x61:  # bindResponse to id 1
        raise wrong("not an LDAP bind response")
    return Outcome(None)


def xmpp(s: Session) -> Outcome:
    stream = (
        f"<?xml version='1.0'?><stream:stream to={quoteattr(s.host)} version='1.0' "
        "xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams'>"
    )
    s.send(stream.encode("utf-8"))
    seen = b""
    while b"<stream:stream" not in seen:
        chunk = s.recv()
        if not chunk:
            raise ConnectionResetError("the server closed the connection")
        seen += chunk
        if not seen.lstrip().startswith(b"<") or len(seen) > 4096:
            raise wrong("not an XMPP stream")
    return Outcome(None)


def smb(s: Session) -> Outcome:
    header = b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0) + b"\x00" * 16
    dialects = (0x0202, 0x0210, 0x0300, 0x0302)
    negotiate = struct.pack("<HHHHI", 36, len(dialects), 1, 0, 0) + os.urandom(16) + b"\x00" * 8
    negotiate += b"".join(struct.pack("<H", d) for d in dialects)
    message = header + negotiate
    s.send(struct.pack("!I", len(message)) + message)
    size = int.from_bytes(s.read(4), "big")
    if not 70 <= size <= 65535:
        raise wrong("not an SMB reply")
    reply = s.read(70)
    if reply[:4] != b"\xfeSMB":
        raise wrong("not an SMB2 reply")
    dialect = struct.unpack_from("<H", reply, 68)[0]
    return Outcome(None, {"dialect": f"{dialect >> 8}.{(dialect >> 4) & 0xF}"})


def websocket(s: Session) -> Outcome:
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    s.send(
        (
            f"GET {s.path} HTTP/1.1\r\nHost: {s.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
    )
    status = s.readline()
    if not status.startswith("HTTP/"):
        raise wrong(f"not an HTTP reply: {status[:60]!r}")
    headers: dict[str, str] = {}
    for _ in range(100):
        line = s.readline()
        if not line:
            break
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    if status.split()[1:2] != ["101"]:
        raise ProbeError("server_error", f"this address does not accept WebSockets: {status[:80]}")
    expected = base64.b64encode(hashlib.sha1((key + _WS_GUID).encode(), usedforsecurity=False).digest()).decode()
    if headers.get("sec-websocket-accept") != expected:
        raise wrong("WebSocket handshake key does not match")
    return Outcome(status)


def plain(s: Session) -> Outcome:
    """``tls://`` and ``tcp://``: being connected (and verified, for TLS) is the whole check."""
    return Outcome(None)
