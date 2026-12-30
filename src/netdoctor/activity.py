"""A record of everything NetDoctor contacts, for engagements where that has to be shown afterwards.

It listens to Python's own audit events, so a connection is recorded however it was made, including
by the standard library. One JSON object per line. It records what was attempted, not what came of it.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import socket
import sys
import threading
from collections.abc import Iterator
from datetime import datetime, timezone
from typing import Any, TextIO

from .fsutil import open_private

_lock = threading.Lock()
_quiet = threading.local()
_sink: TextIO | None = None
_installed = False


def without_secrets(target: str) -> str:
    """A target as typed, minus what may be a password or a session: logins, queries and ``;params``."""
    text = re.sub(r"[?#].*", "", target)
    text = re.sub(r"^([A-Za-z][A-Za-z0-9+.\-]*://)?[^/]*@", r"\1", text)
    return re.sub(r";[^/]*", "", text)


def note(action: str, **fields: Any) -> None:
    """Append one line, if a log is open."""
    with _lock:
        if _sink is None:
            return
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        try:
            _sink.write(json.dumps({"time": now, "action": action, **fields}) + "\n")
            _sink.flush()
        except OSError as exc:
            print(f"netdoctor: warning: the activity log could not be written: {exc}", file=sys.stderr)


@contextlib.contextmanager
def unrecorded() -> Iterator[None]:
    """For socket calls on this thread that send nothing."""
    before = getattr(_quiet, "on", False)
    _quiet.on = True
    try:
        yield
    finally:
        _quiet.on = before


def _is_literal(host: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        with contextlib.suppress(OSError):
            socket.inet_pton(family, host.split("%", 1)[0])
            return True
    return False


def _hook(event: str, args: tuple[Any, ...]) -> None:
    if _sink is None or getattr(_quiet, "on", False):
        return
    try:  # an exception here would abort the operation being recorded
        if event in ("socket.connect", "socket.sendto"):
            sock, address = args[0], args[-1]
            if isinstance(address, tuple):
                protocol = "udp" if sock.type == socket.SOCK_DGRAM else "tcp"
                note("connect", protocol=protocol, address=str(address[0]), port=address[1])
        elif event == "socket.getaddrinfo":
            host = args[0].decode("ascii", "replace") if isinstance(args[0], bytes) else args[0]
            if host and not _is_literal(str(host)):
                note("lookup", name=str(host))
        elif event == "subprocess.Popen":
            note("command", command=[str(a) for a in args[1]])
    except Exception as exc:  # noqa: BLE001
        print(f"netdoctor: warning: an activity was not recorded: {exc}", file=sys.stderr)


def start(path: str, mode: int = 0o600) -> None:
    """Start appending to ``path``. Raises ``OSError`` if it cannot be opened."""
    global _sink, _installed
    fd = open_private(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, mode)
    with _lock:
        _sink = os.fdopen(fd, "a", encoding="utf-8", newline="\n")
        if not _installed:  # an audit hook cannot be removed, only made to do nothing
            sys.addaudithook(_hook)
            _installed = True


def stop() -> None:
    global _sink
    with _lock:
        if _sink is not None:
            with contextlib.suppress(OSError):
                _sink.close()
            _sink = None
