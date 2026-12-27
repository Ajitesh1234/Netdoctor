"""Databases, caches and message brokers."""

from __future__ import annotations

import contextlib
import struct

from .base import Outcome, ProbeError, Session, wrong


def redis(s: Session) -> Outcome:
    s.send(b"*1\r\n$4\r\nPING\r\n")
    line = s.readline()
    if line == "+PONG":
        return Outcome(line, {"auth": "not required"})
    if line.startswith(("-NOAUTH", "-DENIED")):
        return Outcome(line[:200], {"auth": "required"})
    if line.startswith(("-LOADING", "-MASTERDOWN", "-BUSY")):
        raise ProbeError("server_error", line[:200])
    raise wrong(f"not a Redis reply: {line[:60]!r}")


def memcached(s: Session) -> Outcome:
    s.send(b"version\r\n")
    line = s.readline()
    if not line.startswith("VERSION "):
        raise wrong(f"not a memcached reply: {line[:60]!r}")
    return Outcome(line, {"version": line[8:]})


def mysql(s: Session) -> Outcome:
    header = s.read(4)
    length = int.from_bytes(header[:3], "little")
    if header[3] != 0 or not 3 <= length <= 1024:
        raise wrong("not a MySQL greeting")
    body = s.read(length)
    if body[0] == 0xFF:
        message = body[3:].decode("utf-8", "replace")
        raise ProbeError("server_error", f"MySQL error {int.from_bytes(body[1:3], 'little')}: {message[:160]}")
    if body[0] != 10 or b"\x00" not in body[1:]:
        raise wrong("not a MySQL greeting")
    version = body[1:].split(b"\x00", 1)[0].decode("ascii", "replace")
    return Outcome(version, {"version": version})


def postgres(s: Session) -> Outcome:
    s.send(struct.pack("!II", 8, 80877103))  # SSLRequest
    answer = s.recv()
    if answer not in (b"S", b"N"):  # exactly one byte: a chatty banner must not be mistaken for "yes"
        raise wrong("not a PostgreSQL reply")
    if answer == b"S":
        s.start_tls()
    return Outcome(None, {"tls": "offered" if answer == b"S" else "not offered"}, answer == b"S")


def mongodb(s: Session) -> Outcome:
    def element(kind: bytes, name: bytes, value: bytes) -> bytes:
        return kind + name + b"\x00" + value

    fields = element(b"\x10", b"hello", struct.pack("<i", 1)) + element(
        b"\x02", b"$db", struct.pack("<i", 6) + b"admin\x00"
    )
    document = struct.pack("<i", len(fields) + 5) + fields + b"\x00"
    body = struct.pack("<I", 0) + b"\x00" + document
    s.send(struct.pack("<iiii", 16 + len(body), 4242, 0, 2013) + body)
    _length, _request, response_to, opcode = struct.unpack("<iiii", s.read(16))
    if response_to != 4242 or opcode != 2013:
        raise wrong("not a MongoDB reply")
    return Outcome(None)


def _mqtt_string(text: bytes) -> bytes:
    return struct.pack("!H", len(text)) + text


def mqtt(s: Session) -> Outcome:
    variable = _mqtt_string(b"MQTT") + bytes([4, 2]) + struct.pack("!H", 10)  # 3.1.1, clean session
    payload = _mqtt_string(b"netdoctor")
    s.send(bytes([0x10, len(variable) + len(payload)]) + variable + payload)
    reply = s.read(4)
    if reply[:2] != b"\x20\x02":
        raise wrong("not an MQTT CONNACK")
    code = reply[3]
    if code == 0:
        s.send(b"\xe0\x00")  # DISCONNECT
        return Outcome(None, {"auth": "not required"})
    if code in (4, 5):
        return Outcome(None, {"auth": "required"})
    raise ProbeError("server_error", f"the broker refused the connection (code {code})")


def amqp(s: Session) -> Outcome:
    s.send(b"AMQP\x00\x00\x09\x01")
    head = s.read(8)
    if head[:4] == b"AMQP":
        return Outcome(None, {"note": "server speaks a different AMQP version"})
    frame, channel, _size, cls = head[0], head[1:3], head[3:7], head[7:8]
    method = cls + s.read(3)
    if frame != 1 or channel != b"\x00\x00" or method != b"\x00\x0a\x00\x0a":  # connection.start
        raise wrong("not an AMQP reply")
    with contextlib.suppress(OSError):
        s.sock.close()
    return Outcome(None)
