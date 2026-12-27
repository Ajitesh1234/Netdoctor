"""Security audit, port check and the 'is my internet OK?' check, against local servers."""

from __future__ import annotations

import contextlib
import http.server
import socket
import struct
import threading

import pytest

from netdoctor import local, records
from netdoctor import security as audit
from netdoctor.config import Config
from netdoctor.models import Culprit


# ------------------------------------------------------------------ helpers
def _name(text):
    return b"".join(bytes([len(p)]) + p.encode() for p in text.split(".") if p) + b"\x00"


@contextlib.contextmanager
def dns_server(zone, *, authenticated=False, truncate_udp=False):
    """A tiny resolver: ``zone`` maps (name, type) -> list of raw RDATA."""

    def answer(query, udp):
        qid = query[:2]
        labels, i = [], 12
        while query[i]:
            labels.append(query[i + 1 : i + 1 + query[i]].decode())
            i += 1 + query[i]
        qtype = struct.unpack_from("!H", query, i + 1)[0]
        question = query[12 : i + 5]
        flags = 0x8180 | (0x0020 if authenticated else 0)
        if udp and truncate_udp:
            return qid + struct.pack("!HHHHH", flags | 0x0200, 1, 0, 0, 0) + question
        rdata = zone.get((".".join(labels), qtype), [])
        records_ = b"".join(b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 60, len(r)) + r for r in rdata)
        return qid + struct.pack("!HHHHH", flags, 1, len(rdata), 0, 0) + question + records_

    for _attempt in range(20):  # the free UDP port may be taken on TCP
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind(("127.0.0.1", 0))
        port = udp_sock.getsockname()[1]
        tcp_sock = socket.socket()
        try:
            tcp_sock.bind(("127.0.0.1", port))
            break
        except OSError:
            udp_sock.close()
            tcp_sock.close()
    tcp_sock.listen()

    def udp_loop():
        with contextlib.suppress(OSError):
            while True:
                data, peer = udp_sock.recvfrom(4096)
                udp_sock.sendto(answer(data, True), peer)

    def tcp_loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = tcp_sock.accept()
                with conn:
                    size = struct.unpack("!H", conn.recv(2))[0]
                    out = answer(conn.recv(size), False)
                    conn.sendall(struct.pack("!H", len(out)) + out)

    threading.Thread(target=udp_loop, daemon=True).start()
    threading.Thread(target=tcp_loop, daemon=True).start()
    try:
        yield port
    finally:
        udp_sock.close()
        tcp_sock.close()


def txt(text):
    chunks = [text[i : i + 255] for i in range(0, len(text), 255)]
    return b"".join(bytes([len(c)]) + c.encode() for c in chunks)


def grades(items):
    return {i.id: i.grade for i in items}


# ------------------------------------------------------------------ DNS records
def test_records_are_parsed_and_truncation_falls_back_to_tcp():
    zone = {("x.test", records.TXT): [txt("v=spf1 -all")], ("x.test", records.MX): [b"\x00\x0a" + _name("mail.x.test")]}
    with dns_server(zone, truncate_udp=True) as port:
        assert records.query("127.0.0.1", "x.test", records.TXT, 2, port).values == ["v=spf1 -all"]
        assert records.query("127.0.0.1", "x.test", records.MX, 2, port).values == ["10 mail.x.test"]


def test_well_configured_domain_passes_dns_checks():
    zone = {
        ("example.test", records.TXT): [txt("v=spf1 -all")],
        ("_dmarc.example.test", records.TXT): [txt("v=DMARC1; p=reject")],
        ("example.test", records.CAA): [b"\x00\x05issueletsencrypt.org"],
        ("example.test", records.MX): [b"\x00\x0a" + _name("mail.example.test")],
    }
    with dns_server(zone, authenticated=True) as port:
        got = grades(audit.dns_items("www.example.test", ["127.0.0.1"], 2, port))
    assert got == {"dnssec": "pass", "caa": "pass", "spf": "pass", "dmarc": "pass"}


def test_weak_mail_records_are_graded():
    zone = {
        ("example.test", records.TXT): [txt("v=spf1 +all")],
        ("_dmarc.example.test", records.TXT): [txt("v=DMARC1; p=none")],
        ("example.test", records.MX): [b"\x00\x0a" + _name("mail.example.test")],
    }
    with dns_server(zone) as port:
        got = grades(audit.dns_items("example.test", ["127.0.0.1"], 2, port))
    assert got == {"dnssec": "warn", "caa": "warn", "spf": "fail", "dmarc": "warn"}


def test_unanswered_dns_is_unknown_never_fail(closed_port):
    got = grades(audit.dns_items("example.test", ["127.0.0.1"], 0.3, closed_port))
    assert set(got.values()) == {"unknown"}


# ------------------------------------------------------------------ HTTP headers
GOOD = [
    ("Strict-Transport-Security", "max-age=31536000"),
    ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Set-Cookie", "sid=SECRETVALUE; Secure; HttpOnly; SameSite=Lax"),
    ("Server", "web"),
]
BAD = [("Set-Cookie", "sid=SECRETVALUE"), ("Server", "Apache/2.4.1 (Unix)")]


def test_strong_headers_pass():
    got = grades(audit.header_items(GOOD))
    assert set(got.values()) == {"pass"}, got


def test_missing_headers_and_weak_cookies_are_graded_without_leaking_values():
    items = audit.header_items(BAD)
    got = grades(items)
    assert got["hsts"] == "fail" and got["cookies"] == "fail"
    assert got["csp"] == got["nosniff"] == got["framing"] == got["server-version"] == "warn"
    assert "SECRETVALUE" not in str(items)


@pytest.mark.parametrize("value,grade", [("max-age=0", "fail"), ("max-age=300", "warn"), ("max-age=63072000", "pass")])
def test_hsts_lifetime(value, grade):
    assert grades(audit.header_items([("Strict-Transport-Security", value)]))["hsts"] == grade


# ------------------------------------------------------------------ TLS versions
def test_tls_versions_of_a_modern_server(tls_server):
    got = grades(audit.tls_items("127.0.0.1", tls_server, 2))
    assert got["tls1.3"] == "pass" and got["tls1.2"] == "pass"
    # a server limited to TLS 1.2+ must never be reported as accepting old versions
    assert got["old-tls"] in ("pass", "unknown")


def test_tls_versions_unreachable_is_unknown(closed_port):
    assert set(grades(audit.tls_items("127.0.0.1", closed_port, 1)).values()) == {"unknown"}


# ------------------------------------------------------------------ ports
def test_port_scan_tells_open_from_closed(http_server, closed_port):
    result = {p.port: p.state for p in audit.scan_ports("127.0.0.1", [http_server, closed_port], 1)}
    assert result == {http_server: "open", closed_port: "closed"}


def test_port_specifications():
    assert audit.parse_ports("22,80,8000-8002") == (22, 80, 8000, 8001, 8002)
    assert 22 in audit.parse_ports("common") and 3389 in audit.parse_ports("common")
    for bad in ("0", "70000", "a", "5-1", "1-5000", ""):
        with pytest.raises(ValueError):
            audit.parse_ports(bad)


def test_exposed_database_ports_are_flagged():
    opened = [audit.PortResult(6379, "open", "redis"), audit.PortResult(443, "open", "https")]
    items = audit.port_items(opened)
    assert grades(items) == {"port-6379": "fail"}


# ------------------------------------------------------------------ my own connection
class _Generate204(http.server.BaseHTTPRequestHandler):
    status = 204

    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(self.status)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _LoginPage(_Generate204):
    status = 200


@contextlib.contextmanager
def web(handler):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


def _check(port, reference, names=("localhost",)):
    return local.check_internet(
        Config(timeout=1.0, samples=1, reference=reference),
        names=names,
        captive_url=f"http://127.0.0.1:{port}/generate_204",
        time_server=None,
    )


def test_working_connection(monkeypatch):
    with web(_Generate204) as port:
        result = _check(port, (f"127.0.0.1:{port}",))
    assert result.ok and result.verdict.culprit is Culprit.NONE, result


def test_login_page_is_recognised():
    with web(_LoginPage) as port:
        result = _check(port, (f"127.0.0.1:{port}",))
    assert not result.ok and result.verdict.culprit is Culprit.YOUR_NETWORK
    assert grades(result.items)["captive-portal"] == "fail"


def test_no_internet(closed_port):
    result = _check(closed_port, (f"127.0.0.1:{closed_port}",))
    assert not result.ok and result.verdict.culprit is Culprit.YOUR_NETWORK


def test_broken_dns_with_working_internet():
    with web(_Generate204) as port:
        result = _check(port, (f"127.0.0.1:{port}",), names=("does-not-exist.invalid",))
    assert result.verdict.culprit is Culprit.YOUR_DNS


# ------------------------------------------------------------------ end to end
def test_diagnose_with_audit_and_ports(tls_server, tls_cert):
    from netdoctor.runner import diagnose

    cfg = Config(
        icmp=False, reference=(), ca_bundle=str(tls_cert / "c.pem"), audit=True, ports=(tls_server,), timeout=2
    )
    rep = diagnose(f"https://127.0.0.1:{tls_server}/ok", cfg)
    assert grades(rep.audit)["hsts"] == "fail" and grades(rep.audit)["tls1.3"] == "pass"
    assert [(p.port, p.state) for p in rep.ports] == [(tls_server, "open")]
    assert rep.ok  # audit findings are advice, not an outage


def test_no_dns_compare_keeps_the_internet_check_away_from_third_parties(monkeypatch):
    def forbidden(*a, **k):
        raise AssertionError("contacted a third party")

    monkeypatch.setattr(local, "probe", forbidden)
    monkeypatch.setattr(local, "_captive", forbidden)
    monkeypatch.setattr(local, "_clock", forbidden)
    result = local.check_internet(Config(dns_compare=False, timeout=1), names=("localhost",))
    assert result.verdict.culprit is Culprit.UNKNOWN


@pytest.mark.parametrize("length", [300, 900])
def test_long_dns_records_are_kept_or_visibly_cut(length):
    record = "v=spf1 " + "include:mail.example.test " * ((length - 12) // 26) + "-all"
    with dns_server({("example.test", records.TXT): [txt(record)]}) as port:
        items = audit.dns_items("example.test", ["127.0.0.1"], 2, port)
    detail = next(i.detail for i in items if i.id == "spf")
    if len(record) <= 500:
        assert detail == record
    else:
        assert detail.endswith("...") and len(detail) <= 500
