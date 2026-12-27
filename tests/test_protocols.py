"""Protocol checks against small scripted servers. ``scripts/verify_real_servers.py`` runs the
same checks against real server software."""

from __future__ import annotations

import base64
import contextlib
import hashlib
import socket
import struct
import threading
import time

import pytest

from netdoctor import protocols, runner
from netdoctor.config import Config
from netdoctor.models import Severity, Status
from netdoctor.runner import diagnose
from netdoctor.target import parse_target

CFG = Config(timeout=1.0, samples=2, icmp=False, reference=())


@contextlib.contextmanager
def tcp_service(handler):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)
    stop = threading.Event()

    def client(conn):
        with conn, contextlib.suppress(OSError, ValueError, IndexError, struct.error):
            conn.settimeout(2)
            handler(conn)

    def accept():
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=client, args=(conn,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        stop.set()
        srv.close()


@contextlib.contextmanager
def udp_service(reply):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.bind(("127.0.0.1", 0))

    def serve():
        with contextlib.suppress(OSError):
            while True:
                data, peer = srv.recvfrom(4096)
                out = reply(data)
                if out is not None:
                    srv.sendto(out, peer)

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


def lines(greeting, table):
    """A line-based server: send ``greeting``, then answer by command prefix."""

    def handler(conn):
        if greeting:
            conn.sendall(greeting)
        reader = conn.makefile("rb")
        for line in reader:
            for prefix, answer in table.items():
                if line.upper().startswith(prefix):
                    conn.sendall(answer)
                    break
            else:
                conn.sendall(table.get(b"*", b""))

    return handler


def once(expect_prefix, reply):
    def handler(conn):
        data = conn.recv(4096)
        conn.sendall(reply(data) if data.startswith(expect_prefix) else b"-ERR unknown\r\n")
        time.sleep(0.2)

    return handler


def stun_reply(data):
    txid = data[8:20]
    ip = bytes(a ^ b for a, b in zip(socket.inet_aton("203.0.113.7"), b"\x21\x12\xa4\x42"))
    attr = struct.pack("!HHBBH", 0x0020, 8, 0, 1, 4000 ^ 0x2112) + ip
    return struct.pack("!HHI", 0x0101, len(attr), 0x2112A442) + txid + attr


def ntp_reply(offset):
    def reply(data):
        now = time.time() + 2208988800 + offset
        stamp = struct.pack("!II", int(now), int((now % 1) * 2**32))
        return bytes([0x24, 2, 0, 0]) + b"\x00" * 20 + data[40:48] + stamp + stamp

    return reply


def quic_reply(data):
    dcid_len = data[5]
    dcid = data[6 : 6 + dcid_len]
    rest = data[6 + dcid_len :]
    scid = rest[1 : 1 + rest[0]]
    head = bytes([0x80]) + b"\x00" * 4 + bytes([len(scid)]) + scid + bytes([len(dcid)]) + dcid
    return head + struct.pack("!I", 1)


def dns_reply(data):
    return data[:2] + struct.pack("!HHHHH", 0x8180, 1, 0, 0, 0) + data[12:]


def sip_reply(data):
    return b"SIP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n"


def mysql_greeting(conn):
    body = b"\x0a8.0.36\x00" + b"\x00" * 30
    conn.sendall(struct.pack("<I", len(body))[:3] + b"\x00" + body)
    time.sleep(0.2)


def mongo_reply(conn):
    data = conn.recv(4096)
    request_id = data[4:8]
    body = b"\x00" * 4 + b"\x00" + struct.pack("<i", 5) + b"\x00"
    conn.sendall(struct.pack("<i", 16 + len(body)) + b"\x01\x00\x00\x00" + request_id + struct.pack("<i", 2013) + body)


def websocket_upgrade(conn):
    data = conn.recv(4096).decode()
    if not data:
        return
    key = next(x.split(":", 1)[1].strip() for x in data.split("\r\n") if x.lower().startswith("sec-websocket-key"))
    accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
    conn.sendall(
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: " + accept + b"\r\n\r\n"
    )


TCP_SERVERS = {
    "ssh": lines(b"SSH-2.0-OpenSSH_9.6\r\n", {}),
    "smtp": lines(
        b"220 mx ESMTP\r\n", {b"EHLO": b"250-mx\r\n250 SIZE 1000\r\n", b"*": b"502 no\r\n", b"QUIT": b"221 bye\r\n"}
    ),
    "ftp": lines(b"220 ready\r\n", {b"SYST": b"215 UNIX Type: L8\r\n", b"*": b"500 no\r\n"}),
    "imap": lines(
        b"* OK ready\r\n", {b"A1 CAPABILITY": b"* CAPABILITY IMAP4rev1\r\na1 OK done\r\n", b"*": b"a9 BAD\r\n"}
    ),
    "pop3": lines(b"+OK ready\r\n", {b"CAPA": b"+OK\r\nUSER\r\n.\r\n", b"*": b"-ERR\r\n"}),
    "redis": once(b"*1", lambda d: b"+PONG\r\n"),
    "memcached": once(b"version", lambda d: b"VERSION 1.6.21\r\n"),
    "mysql": mysql_greeting,
    "postgres": once(b"\x00\x00\x00\x08", lambda d: b"N"),
    "mongodb": mongo_reply,
    "mqtt": once(b"\x10", lambda d: b"\x20\x02\x00\x00"),
    "amqp": once(b"AMQP", lambda d: b"\x01\x00\x00\x00\x00\x00\x04\x00\x0a\x00\x0a\xce"),
    "ldap": once(b"\x30", lambda d: bytes.fromhex("300c02010161070a010004000400")),
    "rdp": once(b"\x03\x00", lambda d: bytes.fromhex("030000130ed000001234000200080001000000")),
    "xmpp": once(b"<?xml", lambda d: b"<?xml version='1.0'?><stream:stream from='x' id='1'>"),
    "smb": once(
        b"\x00\x00\x00", lambda d: b"\x00\x00\x00\x50\xfeSMB" + b"\x00" * 64 + struct.pack("<H", 0x0302) + b"\x00" * 10
    ),
    "ws": websocket_upgrade,
}
UDP_SERVERS = {"dns": dns_reply, "ntp": ntp_reply(0.0), "stun": stun_reply, "quic": quic_reply, "sip": sip_reply}


def codes(rep):
    return {f.code for f in rep.findings}


@pytest.mark.parametrize("name", sorted(TCP_SERVERS))
def test_tcp_protocol_is_recognised(name):
    with tcp_service(TCP_SERVERS[name]) as port:
        rep = diagnose(f"{name}://127.0.0.1:{port}", CFG)
    assert rep.service is not None and rep.service.ok, (rep.service, rep.findings)
    assert rep.service.protocol == name
    if name in ("ftp", "imap", "pop3"):  # password protocols: these imitation servers offer no TLS
        assert codes(rep) == {"SERVICE_NO_ENCRYPTION"}
    else:
        assert rep.status is Status.HEALTHY, rep.findings


@pytest.mark.parametrize("name", sorted(UDP_SERVERS))
def test_udp_protocol_is_recognised(name):
    with udp_service(UDP_SERVERS[name]) as port:
        rep = diagnose(f"{name}://127.0.0.1:{port}", CFG)
    assert rep.service is not None and rep.service.ok, (rep.service, rep.findings)
    assert not rep.tcp and rep.status is Status.HEALTHY, rep.findings


@pytest.mark.parametrize("name", sorted(TCP_SERVERS))
def test_a_different_service_on_the_port_is_never_reported_as_up(name):
    other = TCP_SERVERS["redis" if name in ("ssh", "smtp", "ftp", "imap", "pop3", "mysql") else "ssh"]
    with tcp_service(other) as port:
        rep = diagnose(f"{name}://127.0.0.1:{port}", CFG)
    assert not rep.service.ok, rep.service
    assert rep.status is Status.FAILING
    assert codes(rep) & {"SERVICE_WRONG_PROTOCOL", "SERVICE_NO_RESPONSE"}


@pytest.mark.parametrize("name", sorted(UDP_SERVERS))
def test_udp_garbage_is_never_reported_as_up(name):
    with udp_service(lambda d: b"nonsense") as port:
        rep = diagnose(f"{name}://127.0.0.1:{port}", CFG)
    assert not rep.service.ok and rep.status is Status.FAILING


def test_silent_udp_service_says_it_cannot_tell():
    with udp_service(lambda d: None) as port:
        rep = diagnose(f"ntp://127.0.0.1:{port}", CFG)
    finding = next(f for f in rep.findings if f.code == "SERVICE_NO_REPLY")
    assert finding.confidence == "low" and rep.verdict.culprit.value == "unknown"


def test_silent_tcp_service_is_reported(closed_port):
    with tcp_service(lambda c: time.sleep(3)) as port:
        rep = diagnose(f"ssh://127.0.0.1:{port}", CFG)
    assert "SERVICE_NO_RESPONSE" in codes(rep)
    assert "TCP_UNREACHABLE" in codes(diagnose(f"ssh://127.0.0.1:{closed_port}", CFG))


def test_server_that_answers_with_an_error_is_not_healthy():
    with tcp_service(lines(b"554 go away\r\n", {})) as port:
        rep = diagnose(f"smtp://127.0.0.1:{port}", CFG)
    assert "SERVICE_ERROR" in codes(rep)


def test_password_protected_redis_counts_as_up():
    with tcp_service(once(b"*1", lambda d: b"-NOAUTH Authentication required.\r\n")) as port:
        rep = diagnose(f"redis://127.0.0.1:{port}", CFG)
    assert rep.service.ok and rep.service.details["auth"] == "required"


def test_unencrypted_mail_is_pointed_out():
    with tcp_service(TCP_SERVERS["smtp"]) as port:
        rep = diagnose(f"smtp://127.0.0.1:{port}", CFG)
    finding = next(f for f in rep.findings if f.code == "SERVICE_NO_ENCRYPTION")
    assert finding.severity is Severity.INFO


@pytest.mark.parametrize("offset,flagged", [(0.0, False), (120.0, True), (-90.0, True)])
def test_wrong_computer_clock_is_noticed(offset, flagged):
    with udp_service(ntp_reply(offset)) as port:
        rep = diagnose(f"ntp://127.0.0.1:{port}", CFG)
    assert ("CLOCK_SKEW" in codes(rep)) is flagged
    assert abs(float(rep.service.details["clock_offset_s"]) - offset) < 1


def test_stun_reports_the_public_address():
    with udp_service(stun_reply) as port:
        rep = diagnose(f"stun://127.0.0.1:{port}", CFG)
    assert rep.service.details["your_public_address"] == "203.0.113.7:4000"


def test_well_known_ports_pick_the_protocol():
    assert parse_target("host.example:22").service == "ssh"
    assert parse_target("host.example:5432").service == "postgres"
    assert parse_target("ssh://host.example").tcp_ports == [22]
    assert parse_target("ntp://host.example").tcp_ports == []
    assert parse_target("example.com").service is None
    assert parse_target("example.com:8443").service is None
    assert parse_target("https://example.com:22").service is None


def test_registry_lists_every_protocol():
    names = {p.name for p in protocols.all_protocols()}
    assert set(TCP_SERVERS) | set(UDP_SERVERS) <= names
    assert {"smtps", "submission", "imaps", "pop3s", "ftps", "ldaps", "mqtts", "rediss", "wss", "tls", "tcp"} <= names


def test_no_probe_ever_sends_a_password():
    seen = []

    def spy(conn):
        conn.sendall(b"220 hi\r\n")
        for line in conn.makefile("rb"):
            seen.append(line.upper())
            conn.sendall(b"250 ok\r\n" if line.upper().startswith(b"EHLO") else b"215 ok\r\n")

    with tcp_service(spy) as port:
        for scheme in ("smtp", "ftp"):
            diagnose(f"{scheme}://127.0.0.1:{port}", CFG)
    assert seen and not [x for x in seen if x.startswith((b"USER", b"PASS", b"AUTH LOGIN", b"AUTH PLAIN"))]


def test_a_hostile_banner_cannot_send_terminal_escape_codes():
    from netdoctor.models import SessionReport
    from netdoctor.report import render_text

    with tcp_service(lines(b"SSH-2.0-evil\x1b]0;owned\x07\x1b[2J\xc2\x9b31m\xe2\x80\xae\r\n", {})) as port:
        rep = runner.diagnose(f"ssh://127.0.0.1:{port}", CFG)
    assert rep.service and rep.service.ok
    shown = render_text(SessionReport("x", "now", [rep])) + rep.explain()
    assert not any(c in shown for c in "\x1b\x07\x9b\u202e"), repr(shown)
    assert "evil" in shown
