"""SMTP, IMAP, POP3 and FTP: greeting, capabilities and the STARTTLS upgrade."""

from __future__ import annotations

import re

from .base import Outcome, ProbeError, Session, wrong


def _reply(s: Session) -> tuple[int, list[str]]:
    """One SMTP/FTP reply (possibly multi-line) -> ``(code, lines)``."""
    lines: list[str] = []
    for _ in range(100):
        line = s.readline()
        if not lines and not re.match(r"[0-9]{3}", line):
            raise wrong(f"unexpected greeting: {line[:60]!r}")
        lines.append(line)
        if line.startswith(lines[0][:3]) and line[3:4] != "-":
            return int(lines[0][:3]), lines
    raise wrong("reply never ended")


def _command(s: Session, text: str) -> tuple[int, list[str]]:
    s.send(text.encode("ascii") + b"\r\n")
    return _reply(s)


def _greeting(s: Session) -> str:
    code, lines = _reply(s)
    if code != 220:
        raise ProbeError("server_error", lines[-1][:200])
    return lines[0][:200]


def smtp(s: Session) -> Outcome:
    banner = _greeting(s)
    code, lines = _command(s, "EHLO netdoctor.invalid")
    if code != 250:
        raise wrong(f"did not accept EHLO: {lines[-1][:80]!r}")
    offered = any(line[4:].strip().upper() == "STARTTLS" for line in lines)
    if s.tls is None and offered:
        code, lines = _command(s, "STARTTLS")
        if code != 220:
            raise ProbeError("server_error", f"STARTTLS refused: {lines[-1][:120]}")
        s.start_tls()
        _command(s, "EHLO netdoctor.invalid")
    s.send(b"QUIT\r\n")
    return Outcome(banner, encrypted=s.tls is not None)


def ftp(s: Session) -> Outcome:
    banner = _greeting(s)
    code, lines = _command(s, "SYST")
    if code not in (215, 530):
        feat_code, _ = _command(s, "FEAT")
        if feat_code != 211:
            raise wrong(f"did not answer like an FTP server: {lines[-1][:80]!r}")
    if s.tls is None:
        code, _ = _command(s, "AUTH TLS")
        if code == 234:
            s.start_tls()
    s.send(b"QUIT\r\n")
    return Outcome(banner, encrypted=s.tls is not None)


def _tagged(s: Session, tag: str, command: str) -> tuple[bool, list[str]]:
    s.send(f"{tag} {command}\r\n".encode("ascii"))
    untagged: list[str] = []
    for _ in range(100):
        line = s.readline()
        if line.startswith(tag + " "):
            return line.upper().startswith(f"{tag} OK".upper()), untagged
        if not line.startswith("* "):
            raise wrong(f"unexpected IMAP reply: {line[:60]!r}")
        untagged.append(line)
    raise wrong("IMAP reply never ended")


def imap(s: Session) -> Outcome:
    banner = s.readline()
    if banner.startswith("* BYE"):
        raise ProbeError("server_error", banner[:200])
    if not banner.startswith(("* OK", "* PREAUTH")):
        raise wrong(f"unexpected greeting: {banner[:60]!r}")
    ok, info = _tagged(s, "a1", "CAPABILITY")
    words = " ".join(info).upper().split()
    if not ok or "CAPABILITY" not in words:
        raise wrong("did not answer CAPABILITY")
    if s.tls is None and "STARTTLS" in words:
        if not _tagged(s, "a2", "STARTTLS")[0]:
            raise ProbeError("server_error", "STARTTLS refused")
        s.start_tls()
    s.send(b"a3 LOGOUT\r\n")
    return Outcome(banner[:200], encrypted=s.tls is not None)


def pop3(s: Session) -> Outcome:
    banner = s.readline()
    if banner.startswith("-ERR"):
        raise ProbeError("server_error", banner[:200])
    if not banner.startswith("+OK"):
        raise wrong(f"unexpected greeting: {banner[:60]!r}")
    s.send(b"CAPA\r\n")
    status = s.readline()
    capabilities: list[str] = []
    if status.startswith("+OK"):
        for _ in range(100):
            line = s.readline()
            if line == ".":
                break
            capabilities.append(line.upper())
    elif not status.startswith("-ERR"):
        raise wrong(f"unexpected reply to CAPA: {status[:60]!r}")
    if s.tls is None and "STLS" in capabilities:
        s.send(b"STLS\r\n")
        if not s.readline().startswith("+OK"):
            raise ProbeError("server_error", "STLS refused")
        s.start_tls()
    s.send(b"QUIT\r\n")
    return Outcome(banner[:200], encrypted=s.tls is not None)
