"""Behaviour that differs between operating systems, checked on any of them."""

from __future__ import annotations

import socket
import sys

import pytest

from netdoctor import netguard, protocols, security
from netdoctor.checks import tcp

# Windows repeats the SYN after a refusal, so "nothing is listening" takes about 2 seconds to arrive.
WINDOWS_REFUSAL_SECONDS = 2.1


@pytest.fixture
def slow_refusal(monkeypatch):
    """A closed port that answers the way Windows sees it: a timeout first, the refusal only after 2 seconds."""

    def connect(address, timeout=None, *args, **kwargs):
        if timeout is not None and timeout < WINDOWS_REFUSAL_SECONDS:
            raise socket.timeout("timed out")
        raise ConnectionRefusedError(10061, "actively refused")

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(socket, "create_connection", connect)


def test_a_short_timeout_still_tells_closed_from_filtered_on_windows(slow_refusal):
    assert security.scan_ports("127.0.0.1", [9], 0.5)[0].state == "closed"
    assert tcp.probe("127.0.0.1", 9, 1, 0.5).error_kind == "refused"
    assert protocols.probe("ssh", "127.0.0.1", ["127.0.0.1"], 9, 0.5).error_kind == "connect_refused"
    with pytest.raises(ConnectionRefusedError):
        netguard.create_connection("127.0.0.1", 9, 0.5)


@pytest.mark.parametrize("platform", ["win32", "linux"])
def test_waiting_longer_to_connect_does_not_change_the_read_timeout(monkeypatch, platform):
    monkeypatch.setattr(sys, "platform", platform)
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        server.listen()
        with netguard.create_connection("127.0.0.1", server.getsockname()[1], 0.5) as sock:
            assert sock.gettimeout() == 0.5


def test_other_systems_keep_the_timeout_that_was_asked_for(monkeypatch):
    asked = []

    def connect(address, timeout=None, *args, **kwargs):
        asked.append(timeout)
        raise ConnectionRefusedError

    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(socket, "create_connection", connect)
    security.scan_ports("127.0.0.1", [9], 0.5)
    assert asked == [0.5]


def test_a_long_enough_timeout_is_left_alone_on_windows(monkeypatch):
    asked, made = [], object()

    def connect(address, timeout=None, *args, **kwargs):
        asked.append(timeout)
        return made  # nothing on it to change

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(socket, "create_connection", connect)
    assert netguard.create_connection("127.0.0.1", 9, 5.0) is made
    assert asked == [5.0]
