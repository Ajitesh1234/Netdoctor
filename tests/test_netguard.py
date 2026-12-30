"""``public_only``: refuse to test private and local addresses (for services that accept targets from others)."""

from __future__ import annotations

import contextlib
import http.server
import socket
import threading

import pytest

from netdoctor import api, netguard
from netdoctor.config import Config

QUIET = {"icmp": False, "dns_compare": False, "reference": (), "timeout": 2.0, "samples": 1}


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "10.0.0.5",
        "192.168.1.1",
        "172.16.0.1",
        "169.254.169.254",  # cloud metadata
        "100.64.0.1",
        "0.0.0.0",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fc00::1",
        "ff02::1",
        "::ffff:127.0.0.1",
        "64:ff9b::a00:1",  # NAT64 wrapping 10.0.0.1
        "2002:7f00:1::",  # 6to4 wrapping 127.0.0.1
    ],
)
def test_private_and_special_addresses_are_not_public(address):
    assert not netguard.is_public(address)


@pytest.mark.parametrize("address", ["93.184.216.34", "1.1.1.1", "2606:4700:4700::1111"])
def test_normal_internet_addresses_are_public(address):
    assert netguard.is_public(address)


@contextlib.contextmanager
def listener(host="127.0.0.1"):
    """A socket that records whether anybody connected to it."""
    hits: list[int] = []
    sock = socket.socket()
    sock.bind((host, 0))
    sock.listen()

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = sock.accept()
                hits.append(1)
                conn.close()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield sock.getsockname()[1], hits
    finally:
        sock.close()


@pytest.mark.parametrize("target", ["127.0.0.1:{p}", "localhost:{p}", "ssh://127.0.0.1:{p}", "[::1]:{p}"])
def test_a_private_target_is_refused_before_anything_is_sent(target):
    with listener() as (port, hits), pytest.raises(netguard.BlockedTargetError):
        api.diagnose(target.format(p=port), Config(public_only=True, ports=(port,), audit=True, **QUIET))
    assert hits == []


def test_private_targets_still_work_without_the_setting():
    with listener() as (port, hits):
        api.diagnose(f"127.0.0.1:{port}", Config(**QUIET))
    assert hits


def test_the_guarded_connect_checks_the_name_it_is_given():
    with listener() as (port, hits), pytest.raises(netguard.BlockedTargetError):
        netguard.create_connection("localhost", port, 1.0, netguard.Limits(public_only=True))
    assert hits == []


def test_a_redirect_to_a_private_address_is_not_followed(monkeypatch):
    # treat 127.0.0.1 as "the public site" and 127.0.0.2 as "inside the network"
    monkeypatch.setattr(netguard, "is_public", lambda a: a == "127.0.0.1")
    # Watch for the connection attempt itself: a Mac has no 127.0.0.2 to listen on.
    tried: list[str] = []
    connect = socket.socket.connect

    def spy(sock, address):
        tried.append(address[0])
        return connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", spy)
    with listener() as (inside, hits):

        class Redirect(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.2:{inside}/latest/meta-data/")
                self.send_header("Content-Length", "0")
                self.end_headers()

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            cfg = Config(public_only=True, audit=True, **QUIET)
            report = api.diagnose(f"http://127.0.0.1:{srv.server_address[1]}/", cfg)
        finally:
            srv.shutdown()
            srv.server_close()
    assert "127.0.0.1" in tried  # the watch works
    assert "127.0.0.2" not in tried
    assert hits == []
    assert "HTTP_PRIVATE_REDIRECT" in [f.code for f in report.findings]
    assert report.verdict is not None and "private" in report.verdict.evidence[0]


def test_port_scan_refuses_private_hosts_when_asked(closed_port):
    with pytest.raises(netguard.BlockedTargetError):
        api.scan_ports("127.0.0.1", [closed_port], 1.0, public_only=True)
