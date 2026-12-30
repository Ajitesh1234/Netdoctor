"""Ask a TLS server what it accepts by writing the ClientHello ourselves.

The local OpenSSL refuses to offer old protocols and broken ciphers, so it cannot say whether a
*server* would accept them. A hand-written ClientHello can. Each probe sends one hello, reads the
first answer and closes; no key exchange is completed and no application data is sent.

The same trick detects post-quantum key exchange: a TLS 1.3 hello that names only the hybrid
ML-KEM groups (RFC 10024) and sends no key share makes a capable server answer with a
HelloRetryRequest naming the group it wants.
"""

from __future__ import annotations

import ipaddress
import os
import socket
import ssl
import struct
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from . import netguard
from .suites import FORWARD_SECRET, NO_FORWARD_SECRECY, WEAK_SUITES

SSL3, TLS10, TLS11, TLS12, TLS13 = 0x0300, 0x0301, 0x0302, 0x0303, 0x0304

PQ_GROUPS = {0x11EC: "X25519MLKEM768", 0x11EB: "SecP256r1MLKEM768", 0x11ED: "SecP384r1MLKEM1024"}
_CLASSIC_GROUPS = (0x001D, 0x0017, 0x0018, 0x0019, 0x001E, 0x0100, 0x0101, 0x0015, 0x0013)
_SIGNATURE_SCHEMES = (
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080A, 0x080B,
    0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0402, 0x0202,
)  # fmt: skip
_TLS13_SUITES = (0x1301, 0x1302, 0x1303)
_HELLO_RETRY = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
_MAX_BYTES = 256_000

# offered by ordinary servers: tried first
_COMMON = (
    0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009E, 0x009F, 0xCCAA, 0x00A2, 0x00A3,
    0xC009, 0xC013, 0xC00A, 0xC014, 0xC023, 0xC027, 0xC024, 0xC028, 0x0033, 0x0039, 0x0067, 0x006B,
    0x0032, 0x0038, 0xC0AC, 0xC0AD, 0xC09E, 0xC09F,
    0x002F, 0x0035, 0x003C, 0x003D, 0x009C, 0x009D, 0xC09C, 0xC09D,
)  # fmt: skip
STATIC_RSA = NO_FORWARD_SECRECY  # RSA key transport, static (EC)DH, plain PSK and Kerberos
_NORMAL = tuple(dict.fromkeys((*_COMMON, *FORWARD_SECRET)))
_EVERYTHING = tuple(dict.fromkeys((*_NORMAL, *(code for group in WEAK_SUITES.values() for code in group), *STATIC_RSA)))
_CHUNK = 100  # some servers read only the start of a very long list
_RETRIES = 3
_PATIENCE = 8  # times the timeout: after this, what is still open stays unknown

Upgrade = Callable[[socket.socket], None]
"""Takes a fresh connection to where TLS starts (STARTTLS and friends)."""


def _chunks(codes: tuple[int, ...]) -> list[tuple[int, ...]]:
    return [codes[i : i + _CHUNK] for i in range(0, len(codes), _CHUNK)]


@dataclass
class Reply:
    kind: str  # hello | alert | closed | dropped | silent | not_tls | unreachable
    version: int = 0
    cipher: int = 0
    group: int = 0
    chain: list[bytes] = field(default_factory=list)


@dataclass
class Survey:
    """``True`` accepted, ``False`` refused, ``None`` could not be determined."""

    reachable: bool = False
    versions: dict[int, bool | None] = field(default_factory=dict)
    weak: dict[str, str | bool | None] = field(default_factory=dict)  # str: the suite the server chose
    static_rsa: str | bool | None = None
    pq: str | bool | None = None
    chain: list[bytes] = field(default_factory=list)
    note: str = ""
    """Why the server could not be tested, when there is more to say than silence."""


# --------------------------------------------------------------------------- the hello
def _extension(kind: int, data: bytes) -> bytes:
    return struct.pack("!HH", kind, len(data)) + data


def _numbers(values: tuple[int, ...]) -> bytes:
    return struct.pack(f"!H{len(values)}H", 2 * len(values), *values)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


def client_hello(host: str, version: int, ciphers: tuple[int, ...], groups: tuple[int, ...]) -> bytes:
    """One TLS record holding a ClientHello that offers exactly ``version``/``ciphers``/``groups``."""
    extensions = b""
    if not _is_ip(host):
        name = host.encode("idna")
        extensions += _extension(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    if version != SSL3:
        extensions += _extension(10, _numbers(groups))
        extensions += _extension(11, b"\x01\x00")  # uncompressed points
        extensions += _extension(13, _numbers(_SIGNATURE_SCHEMES))
        extensions += _extension(23, b"")  # extended master secret
        extensions += _extension(0xFF01, b"\x00")  # secure renegotiation
    if version == TLS13:
        extensions += _extension(43, b"\x02\x03\x04")
        extensions += _extension(51, b"\x00\x00")  # no key share: the server has to name its group
    legacy = min(version, TLS12)
    session = os.urandom(32) if version == TLS13 else b""
    body = struct.pack("!H", legacy) + os.urandom(32) + bytes([len(session)]) + session
    body += _numbers(ciphers) + b"\x01\x00"
    if extensions:
        body += struct.pack("!H", len(extensions)) + extensions
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, min(legacy, TLS10), len(message)) + message


# --------------------------------------------------------------------------- the answer
def _server_hello(body: bytes, reply: Reply) -> None:
    if len(body) < 38 or len(body) < 38 + body[34]:  # version, random, session id, cipher, compression
        raise struct.error("ServerHello is too short")
    reply.version = struct.unpack_from("!H", body, 0)[0]
    retry = body[2:34] == _HELLO_RETRY
    at = 35 + body[34]
    reply.cipher = struct.unpack_from("!H", body, at)[0]
    at += 5  # cipher, compression, extensions length
    while at + 4 <= len(body):
        kind, size = struct.unpack_from("!HH", body, at)
        data = body[at + 4 : at + 4 + size]
        if kind == 43 and len(data) == 2:
            reply.version = struct.unpack("!H", data)[0]
        elif kind == 51 and len(data) >= 2 and (retry or len(data) > 4):
            reply.group = struct.unpack_from("!H", data, 0)[0]
        at += 4 + size


def _certificates(body: bytes) -> list[bytes]:
    chain, at = [], 3
    while at + 3 <= len(body):
        size = int.from_bytes(body[at : at + 3], "big")
        chain.append(body[at + 3 : at + 3 + size])
        at += 3 + size
    return chain


def _read(sock: socket.socket, deadline: float, want_chain: bool) -> Reply:
    reply = Reply("closed")
    buffer, messages, total = b"", b"", 0

    def need(n: int) -> bytes:
        nonlocal buffer, total
        while len(buffer) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            sock.settimeout(left)
            chunk = sock.recv(16384)
            total += len(chunk)
            if not chunk or total > _MAX_BYTES:
                raise ConnectionResetError
            buffer += chunk
        out, buffer = buffer[:n], buffer[n:]
        return out

    try:
        while True:
            kind, major, _, size = struct.unpack("!BBBH", need(5))
            if kind not in (20, 21, 22) or major != 3 or size > 18_432:
                return reply if reply.kind == "hello" else Reply("not_tls")
            data = need(size)
            if kind == 21:
                if len(data) >= 2 and data[0] == 1:
                    continue  # only a warning
                return reply if reply.kind == "hello" else Reply("alert")
            if kind != 22:
                return reply
            messages += data
            while len(messages) >= 4 and len(messages) >= 4 + int.from_bytes(messages[1:4], "big"):
                length = int.from_bytes(messages[1:4], "big")
                message, body, messages = messages[0], messages[4 : 4 + length], messages[4 + length :]
                if message == 2:
                    try:
                        _server_hello(body, reply)
                    except (struct.error, IndexError):
                        return Reply("not_tls")  # nonsense is not a refusal, and earns no pass
                    reply.kind = "hello"
                    if not want_chain or reply.version == TLS13:
                        return reply
                elif message == 11 and reply.kind == "hello":
                    reply.chain = _certificates(body)
                    return reply
                elif message == 14:
                    return reply
    except TimeoutError:
        return reply if reply.kind == "hello" else Reply("silent")
    except (OSError, struct.error, IndexError):  # closed, reset, or nonsense
        return reply


def hello(
    host: str,
    port: int,
    timeout: float,
    limits: netguard.Limits,
    version: int,
    ciphers: tuple[int, ...],
    groups: tuple[int, ...] = _CLASSIC_GROUPS,
    want_chain: bool = False,
    upgrade: Upgrade | None = None,
) -> Reply:
    deadline = time.monotonic() + timeout
    try:
        sock = netguard.create_connection(host, port, timeout, limits)
    except netguard.BlockedTargetError:
        raise
    except OSError:
        return Reply("unreachable")
    with sock:
        if upgrade is not None:
            try:
                upgrade(sock)
            except (OSError, ValueError):
                return Reply("unreachable")  # never got as far as TLS, so this is not a refusal
        if upgrade is not None:
            deadline = time.monotonic() + timeout  # a slow opening exchange must not use up the handshake's time
        try:
            sock.settimeout(timeout)
            sock.sendall(client_hello(host, version, ciphers, groups))
        except TimeoutError:
            return Reply("silent")
        except (OSError, UnicodeError):
            return Reply("closed")
        return _read(sock, deadline, want_chain)


# --------------------------------------------------------------------------- the survey
def _fetch_certificates(
    host: str, port: int, timeout: float, limits: netguard.Limits, upgrade: Upgrade | None = None
) -> list[bytes]:
    """For TLS 1.3, where certificates are encrypted: let OpenSSL do the handshake."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we read the certificate to grade it; trust is checked elsewhere
    try:
        with netguard.create_connection(host, port, timeout, limits) as sock:
            if upgrade is not None:
                upgrade(sock)
                sock.settimeout(timeout)
            with ctx.wrap_socket(sock, server_hostname=host) as tls:
                get_chain = getattr(tls, "get_unverified_chain", None)  # Python 3.13+
                if get_chain is not None:
                    return [bytes(der) for der in get_chain()]
                leaf = tls.getpeercert(binary_form=True)
                return [leaf] if leaf else []
    except (OSError, ValueError):
        return []


def survey(
    host: str, port: int, timeout: float, limits: netguard.Limits = netguard.UNLIMITED, upgrade: Upgrade | None = None
) -> Survey:
    def ask(
        version: int, ciphers: tuple[int, ...], groups: tuple[int, ...] = _CLASSIC_GROUPS, want_chain: bool = False
    ) -> Reply:
        return hello(host, port, timeout, limits, version, ciphers, groups, want_chain, upgrade)

    def normal12() -> Reply:
        return ask(TLS12, _NORMAL, want_chain=True)

    def normal13() -> Reply:
        return ask(TLS13, _TLS13_SUITES, groups=(*PQ_GROUPS, *_CLASSIC_GROUPS))

    result = Survey()
    # servers that need an opening exchange (mail above all) often limit connections: be gentler with them
    workers = 4 if upgrade is None else 2
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="nd-tls") as pool:
        first12, first13 = pool.submit(normal12), pool.submit(normal13)
        base12, base13 = first12.result(), first13.result()
        fallback = False
        if "hello" not in (base12.kind, base13.kind):
            # Maybe it only speaks what no sane client offers. That server matters most.
            base12 = ask(TLS12, _EVERYTHING, want_chain=True)
            fallback = True
            if base12.kind != "hello":
                if upgrade is not None and base12.kind == "unreachable":
                    result.note = "The switch to TLS failed on later connections (servers may limit how often one client connects)."
                return result  # does not speak TLS to us: nothing can be concluded
        result.reachable = True

        asks: dict[str, tuple[int, tuple[int, ...]]] = {
            "ssl3": (SSL3, _EVERYTHING),
            "tls1.0": (TLS10, _EVERYTHING),
            "tls1.1": (TLS11, _EVERYTHING),
            "tls1.2": (TLS12, _EVERYTHING),
        }
        groups = {**WEAK_SUITES, "static-rsa": STATIC_RSA}
        for name, suites in groups.items():
            for i, chunk in enumerate(_chunks(tuple(suites))):
                asks[f"{name}#{i}"] = (TLS12, chunk)
        probes = {key: pool.submit(ask, version, suites) for key, (version, suites) in asks.items()}
        replies = {key: future.result() for key, future in probes.items()}

    flaky = False
    deadline = time.monotonic() + _PATIENCE * timeout

    def control() -> Reply:
        if base12.kind == "hello":
            return ask(TLS12, _EVERYTHING) if fallback else normal12()
        return normal13()

    def settle(reply: Reply, again: Callable[[], Reply]) -> Reply:
        """A dropped connection may be a limit or a dead backend rather than a refusal.

        Ask again, alone, several times. Any different answer shows that drops mean nothing here.
        """
        nonlocal flaky
        if reply.kind != "closed":
            return reply
        for _ in range(_RETRIES):
            if time.monotonic() > deadline:
                return Reply("dropped")
            reply = again()
            if reply.kind != "closed":
                flaky = True
                return reply
        if control().kind != "hello":
            flaky = True
        return reply

    def repeat(key: str) -> Callable[[], Reply]:
        return lambda: ask(*asks[key])

    def pq_hello() -> Reply:
        return ask(TLS13, _TLS13_SUITES, groups=tuple(PQ_GROUPS))

    if upgrade is not None and any(r.kind == "unreachable" for r in replies.values()):
        flaky = True  # it turned some connections away, so a drop elsewhere proves nothing
    replies = {key: settle(reply, repeat(key)) for key, reply in replies.items()}
    base13 = settle(base13, normal13)
    pq_reply = None
    if base13.kind == "hello" and base13.version == TLS13:
        pq_reply = settle(pq_hello(), pq_hello)
    if flaky:  # then no drop, however often repeated, proves a refusal
        replies = {key: Reply("dropped") if r.kind == "closed" else r for key, r in replies.items()}
        base13 = Reply("dropped") if base13.kind == "closed" else base13
        if pq_reply and pq_reply.kind == "closed":
            pq_reply = Reply("dropped")

    def answer(reply: Reply, accepted: bool) -> bool | None:
        if accepted:
            return True
        return False if reply.kind in ("hello", "alert", "closed") else None

    for name, version in (("ssl3", SSL3), ("tls1.0", TLS10), ("tls1.1", TLS11), ("tls1.2", TLS12)):
        reply = replies[name]
        result.versions[version] = answer(reply, reply.kind == "hello" and reply.version == version)
    result.versions[TLS13] = answer(base13, base13.kind == "hello" and base13.version == TLS13)

    for name, suites in groups.items():
        found: str | bool | None = False
        for key in (k for k in asks if k.startswith(f"{name}#")):
            reply = replies[key]
            outcome = answer(reply, reply.kind == "hello" and reply.cipher in asks[key][1])
            if outcome:
                found = suites[reply.cipher]
                break
            if outcome is None:
                found = None
        if name == "static-rsa":
            result.static_rsa = found
        else:
            result.weak[name] = found

    if pq_reply:
        named = answer(pq_reply, pq_reply.kind == "hello" and pq_reply.group in PQ_GROUPS)
        result.pq = PQ_GROUPS[pq_reply.group] if named else named
    else:
        result.pq = False if result.versions[TLS13] is False else None

    result.chain = base12.chain or _fetch_certificates(host, port, timeout, limits, upgrade)
    return result
