"""The plain-text opening that switches a connection to TLS, so the TLS checks can run behind it.

Only the public opening commands are sent. **No credentials are sent.**
"""

from __future__ import annotations

import re
import socket
import struct
import time

from .protocols.base import ProbeError, Session

_SSL_REQUEST = struct.pack("!II", 8, 80877103)  # PostgreSQL


class UpgradeError(OSError):
    """The exchange did not finish, so nothing is known about the server's TLS."""


class UpgradeRefusedError(UpgradeError):
    """The server clearly answered that it does not switch to TLS."""


def _reply(s: Session) -> int:
    """The status code of one SMTP or FTP reply, which may span lines."""
    first = ""
    for _ in range(100):
        line = s.readline()
        if not first:
            if not re.match(r"[0-9]{3}", line):
                raise UpgradeError("the server did not answer like this protocol")
            first = line
        if line.startswith(first[:3]) and line[3:4] != "-":
            return int(first[:3])
    raise UpgradeError("the reply never ended")


def _command(s: Session, text: bytes) -> int:
    s.send(text + b"\r\n")
    return _reply(s)


def _check(code: int, wanted: int) -> None:
    if 500 <= code < 600:  # a permanent "no"; 4xx means "not now"
        raise UpgradeRefusedError(f"the server answered {code}")
    if code != wanted:
        raise UpgradeError(f"the server answered {code}")


def _smtp(s: Session) -> None:
    for code, wanted in ((_reply(s), 220), (_command(s, b"EHLO netdoctor.invalid"), 250)):
        if code != wanted:
            raise UpgradeError(f"the server answered {code}")
    _check(_command(s, b"STARTTLS"), 220)


def _ftp(s: Session) -> None:
    code = _reply(s)
    if code != 220:
        raise UpgradeError(f"the server answered {code}")
    _check(_command(s, b"AUTH TLS"), 234)


def _imap(s: Session) -> None:
    if not s.readline().startswith("* OK"):
        raise UpgradeError("the server did not greet like an IMAP server")
    s.send(b"a1 STARTTLS\r\n")
    for _ in range(100):
        words = s.readline().upper().split()
        if words[:1] == ["A1"]:
            if words[1:2] == ["OK"]:
                return
            if words[1:2] in (["NO"], ["BAD"]):
                raise UpgradeRefusedError("the server rejected STARTTLS")
            break
        if words[:1] != ["*"] or words[1:2] == ["BYE"]:
            break
    raise UpgradeError("the server did not answer STARTTLS")


def _pop3(s: Session) -> None:
    if not s.readline().startswith("+OK"):
        raise UpgradeError("the server did not greet like a POP3 server")
    s.send(b"STLS\r\n")
    answer = s.readline()
    if answer.startswith("-ERR"):
        raise UpgradeRefusedError("the server rejected STLS")
    if not answer.startswith("+OK"):
        raise UpgradeError("the server did not answer STLS")


def _postgres(s: Session) -> None:
    s.send(_SSL_REQUEST)
    answer = s.read(1)
    if answer == b"N":
        raise UpgradeRefusedError("the server does not accept SSL")
    if answer != b"S":
        raise UpgradeError("the server did not answer like PostgreSQL")


_DIALOGS = {
    "smtp": _smtp,
    "submission": _smtp,
    "ftp": _ftp,
    "imap": _imap,
    "pop3": _pop3,
    "postgres": _postgres,
}
PROTOCOLS = frozenset(_DIALOGS)


def upgrade(sock: socket.socket, protocol: str, host: str, timeout: float) -> None:
    """Bring ``sock`` to the point where the TLS handshake starts, within ``timeout`` seconds."""
    session = Session(sock, host, timeout, None)
    session.deadline = time.monotonic() + timeout
    try:
        _DIALOGS[protocol](session)
    except ProbeError as exc:
        raise UpgradeError(str(exc)) from exc
    except UpgradeError:
        raise
    except OSError as exc:
        raise UpgradeError(f"{type(exc).__name__}: {exc}") from exc
    if session.buffer:  # more than the answer arrived: the handshake could not be trusted to be clean
        raise UpgradeError("the server sent data ahead of the TLS handshake")
