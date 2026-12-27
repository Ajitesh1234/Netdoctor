"""CORS, TRACE, security.txt, script policy and mail transport policy."""

from __future__ import annotations

import datetime
import http.server
import threading

import pytest

from conftest import QuietHTTPServer, server_tls_context
from netdoctor import api, records, security
from netdoctor.config import Config
from test_audit import _name, dns_server, txt

QUIET = {"icmp": False, "dns_compare": False, "reference": (), "timeout": 2.0, "samples": 1}
NOW = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc)


def grades(items):
    return {i.id: i.grade for i in items}


@pytest.mark.parametrize(
    "headers,grade",
    [
        ([("Access-Control-Allow-Origin", "PROBE"), ("Access-Control-Allow-Credentials", "true")], "fail"),
        ([("Access-Control-Allow-Origin", "null"), ("Access-Control-Allow-Credentials", "true")], "warn"),
        ([("Access-Control-Allow-Origin", "PROBE")], "info"),
        ([("Access-Control-Allow-Origin", "*")], "pass"),
        ([("Access-Control-Allow-Origin", "https://app.example.test"), ("Access-Control-Allow-Credentials", "true")], "pass"),
        ([], "pass"),
    ],
)  # fmt: skip
def test_cors_grading(headers, grade):
    headers = [(k, security.CORS_ORIGIN if v == "PROBE" else v) for k, v in headers]
    assert security.cors_item(headers).grade == grade


@pytest.mark.parametrize(
    "status,body,grade",
    [
        (200, "Contact: mailto:s@example.test\nExpires: 2027-06-01T00:00:00Z\n", "pass"),
        (200, "Contact: mailto:s@example.test\n", "warn"),  # RFC 9116 requires Expires
        (200, "Contact: mailto:s@example.test\nExpires: 2026-01-01T00:00:00z\n", "warn"),
        (200, "Contact: mailto:s@example.test\nExpires: someday\n", "warn"),
        (200, "<html>not found</html>", "info"),
        (404, "", "info"),
        (503, "", "unknown"),
    ],
)
def test_security_txt_grading(status, body, grade):
    assert security.security_txt_item(status, body.encode(), NOW).grade == grade


@pytest.mark.parametrize(
    "policy,grade",
    [
        ("default-src 'self'", "pass"),
        ("default-src 'self' 'unsafe-inline'", "warn"),
        ("script-src 'self' 'unsafe-inline'; default-src 'none'", "warn"),
        ("default-src 'unsafe-inline'; script-src 'self'", "pass"),  # only styles fall back to default-src
        ("script-src 'unsafe-inline' 'nonce-abc123'", "pass"),  # browsers ignore unsafe-inline then
        ("script-src 'strict-dynamic' 'unsafe-inline' 'sha256-AAAA'", "pass"),
    ],
)
def test_inline_scripts_in_the_policy(policy, grade):
    assert grades(security.header_items([("Content-Security-Policy", policy)]))["csp"] == grade


class Leaky(http.server.BaseHTTPRequestHandler):
    """A site with a reflecting CORS policy, TRACE enabled and a security.txt."""

    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/.well-known/security.txt":
            self.reply(301, headers=[("Location", "/security.txt")])
        elif self.path == "/security.txt":
            self.reply(200, b"Contact: mailto:s@localhost\nExpires: 2099-01-01T00:00:00Z\n")
        else:
            origin = self.headers.get("Origin")
            cors = [("Access-Control-Allow-Origin", origin), ("Access-Control-Allow-Credentials", "true")]
            self.reply(200, headers=cors if origin else [])

    def do_TRACE(self):
        self.reply(200, f"TRACE {self.path}\r\n{self.headers}".encode(), [("Content-Type", "message/http")])


@pytest.fixture()
def leaky_site(tls_cert):
    srv = QuietHTTPServer(("127.0.0.1", 0), Leaky)
    srv.socket = server_tls_context(tls_cert).wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"https://localhost:{srv.server_address[1]}/"
    srv.shutdown()
    srv.server_close()


def test_audit_of_a_live_site(leaky_site, tls_cert):
    report = api.audit(leaky_site, Config(ca_bundle=str(tls_cert / "c.pem"), **QUIET))
    got = grades(report.audit)
    assert got["cors"] == "fail" and got["http-trace"] == "warn" and got["security-txt"] == "pass"


MX = b"\x00\x0a" + _name("mail.example.test")


def mail(zone, fetch):
    with dns_server(zone) as port:
        return grades(security.mail_policy_items("www.example.test", ["127.0.0.1"], 2, fetch, port))


@pytest.mark.parametrize("mode,grade", [("enforce", "pass"), ("testing", "warn"), ("none", "warn")])
def test_mta_sts_policy_modes(mode, grade):
    zone = {
        ("example.test", records.MX): [MX],
        ("_mta-sts.example.test", records.TXT): [txt("v=STSv1; id=1")],
        ("_smtp._tls.example.test", records.TXT): [txt("v=TLSRPTv1; rua=mailto:t@example.test")],
    }
    asked = []

    def fetch(host, path):
        asked.append((host, path))
        return 200, f"version: STSv1\r\nmode: {mode}\r\nmx: mail.example.test\r\nmax_age: 86400\r\n".encode()

    got = mail(zone, fetch)
    assert got == {"mta-sts": grade, "tls-rpt": "pass"}
    assert asked == [("mta-sts.example.test", "/.well-known/mta-sts.txt")]


def test_announced_but_unserved_mta_sts_is_flagged():
    zone = {("example.test", records.MX): [MX], ("_mta-sts.example.test", records.TXT): [txt("v=STSv1; id=1")]}
    assert mail(zone, lambda *a: (404, b""))["mta-sts"] == "warn"

    def unreachable(*a):
        raise OSError("down")

    assert mail(zone, unreachable)["mta-sts"] == "unknown"


def test_no_mail_policy_is_information_and_no_mail_means_no_items():
    assert mail({("example.test", records.MX): [MX]}, None) == {"mta-sts": "info", "tls-rpt": "info"}
    assert mail({}, None) == {}


def test_unanswered_mail_lookups_are_unknown(closed_port):
    got = grades(security.mail_policy_items("example.test", ["127.0.0.1"], 0.3, None, closed_port))
    assert got == {"mta-sts": "unknown", "tls-rpt": "unknown"}
