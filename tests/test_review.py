"""Defects found by review: wrong diagnoses, broken promises, hostile input."""

from __future__ import annotations

import contextlib
import json
import socket
import struct
import threading
import time

import pytest

from netdoctor import analysis, cli, local, runner, security, verdict
from netdoctor.checks import http as http_check
from netdoctor.config import Config
from netdoctor.models import (
    ConnectionReport,
    Culprit,
    DnsResult,
    HttpHop,
    HttpResult,
    ReferenceResult,
    ResolverAnswer,
    ServiceResult,
    SessionReport,
    Status,
    TargetReport,
    TcpResult,
    TlsResult,
    Verdict,
)
from netdoctor.protocols import udp
from netdoctor.protocols.base import ProbeError
from netdoctor.report import render_markdown

IP = "93.184.216.34"
CFG = Config(icmp=False, reference=(), dns_compare=False, samples=2, timeout=2.0)
BLOCKED_REFS = [ReferenceResult("1.1.1.1:443", False, None, 100.0)]


def tcp_ok(address=IP, port=443):
    return TcpResult(port, address, "ipv6" if ":" in address else "ipv4", 5, 5, 0.0, avg_ms=20.0)


def tcp_dead(address=IP, kind="timeout", port=443):
    return TcpResult(port, address, "ipv6" if ":" in address else "ipv4", 5, 0, 100.0, error="e", error_kind=kind)


def judged(host="x.test", cfg=None, **fields):
    rep = TargetReport(host, host)
    rep.dns = DnsResult(True, [IP], 10.0)
    rep.tcp = [tcp_ok()]
    for key, value in fields.items():
        setattr(rep, key, value)
    analysis.analyze(rep, cfg or Config())
    rep.verdict = verdict.decide(rep)
    return rep


def codes(rep):
    return {f.code for f in rep.findings}


@contextlib.contextmanager
def server(handle):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)

    def client(conn):
        with conn, contextlib.suppress(OSError):
            handle(conn)

    def accept():
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=client, args=(srv.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


def responder(response: bytes):
    def handle(conn):
        conn.recv(4096)
        conn.sendall(response)

    return handle


# ------------------------------------------------------------------ certificates and loading
def test_a_redirect_to_a_bad_certificate_is_not_healthy():
    failed = HttpResult(
        False,
        "http",
        final_url="https://other.test/",
        error="expired",
        error_kind="cert_expired",
        hops=[HttpHop("http://x.test/", 302, "Found", 1, 1)],
    )
    rep = judged(tcp=[tcp_ok(port=80)], http=failed)
    assert rep.status is Status.FAILING and "TLS_CERT_EXPIRED" in codes(rep)
    assert "other.test" in rep.summary


def test_a_redirect_to_a_bad_certificate_end_to_end(tls_cert):
    with server(responder(b"HTTP/1.1 302 F\r\nLocation: https://127.0.0.1:%d/\r\nContent-Length: 0\r\n\r\n" % 1)) as p:
        rep = runner.diagnose(f"http://127.0.0.1:{p}/", CFG)
    assert rep.status is Status.FAILING


@pytest.mark.parametrize("protocol", ["tls", "imaps", "ldaps", "wss"])
def test_a_bad_certificate_on_a_tls_only_protocol_is_critical(protocol):
    service = ServiceResult(
        protocol, False, IP, 993, error_kind="tls_error", tls=TlsResult(False, error_kind="cert_expired")
    )
    assert judged(tcp=[tcp_ok(port=993)], service=service).status is Status.FAILING


def test_a_bad_certificate_on_optional_starttls_is_still_a_warning():
    service = ServiceResult(
        "smtp", False, IP, 25, error_kind="tls_error", tls=TlsResult(False, error_kind="self_signed")
    )
    assert judged(tcp=[tcp_ok(port=25)], service=service).status is Status.DEGRADED


@pytest.mark.parametrize(
    "tls,http",
    [
        (TlsResult(True), HttpResult(False, error_kind="timeout", error="t")),
        (TlsResult(False, error_kind="reset"), HttpResult(False, error_kind="reset", error="r")),
        (TlsResult(False, error_kind="error", error="bad"), HttpResult(False, error_kind="error", error="bad")),
    ],
)
def test_a_site_that_cannot_be_loaded_is_failing(tls, http):
    assert judged(tls=tls, http=http).status is Status.FAILING


def test_an_unknown_issuer_fails_and_is_not_blamed_on_the_path():
    rep = judged(
        tls=TlsResult(False, error_kind="untrusted_issuer"), http=HttpResult(False, error_kind="untrusted_issuer")
    )
    assert rep.status is Status.FAILING and rep.verdict.culprit is Culprit.UNKNOWN
    assert "intermediate" in next(f.hint for f in rep.findings if f.code == "TLS_UNTRUSTED_ISSUER")


def test_a_certificate_not_valid_yet_may_be_your_clock():
    rep = judged(tls=TlsResult(False, error_kind="cert_not_yet_valid"))
    assert rep.verdict.culprit is Culprit.UNKNOWN and "clock" in rep.verdict.advice.lower() + rep.summary.lower()


# ------------------------------------------------------------------ DNS
def blocked(address, verified_address="unreachable"):
    return DnsResult(
        True,
        [address],
        10.0,
        public=[ResolverAnswer("1.1.1.1", True, [IP])],
        verified={address: verified_address, IP: "valid"},
    )


@pytest.mark.parametrize("address", ["0.0.0.0", "127.0.0.1", "198.51.100.9"])
def test_dns_blocking_is_blamed_on_your_dns(address):
    rep = judged(dns=blocked(address), tcp=[tcp_dead(address, "refused")])
    assert rep.verdict.culprit is Culprit.YOUR_DNS


def test_a_name_that_points_to_this_machine_everywhere_is_not_blamed_on_your_dns():
    dns = DnsResult(True, ["127.0.0.1"], 5.0, public=[ResolverAnswer("1.1.1.1", True, ["127.0.0.1"])])
    rep = judged(dns=dns, tcp=[tcp_ok("127.0.0.1")])
    assert "DNS_SINKHOLE" not in codes(rep) and rep.status is Status.HEALTHY


def test_nxdomain_without_a_second_opinion_is_unknown():
    rep = judged(dns=DnsResult(False, error_kind="nxdomain", error="x"), tcp=[])
    assert rep.verdict.culprit is Culprit.UNKNOWN


def test_a_name_with_no_address_is_not_called_nonexistent():
    public = [ResolverAnswer("1.1.1.1", False, rcode=0, error_kind="nodata")]
    rep = judged(dns=DnsResult(False, error_kind="nxdomain", error="x", public=public), tcp=[])
    assert "DNS_NXDOMAIN" not in codes(rep) and "no IP address" in rep.summary


# ------------------------------------------------------------------ whose fault
def test_blocked_reference_addresses_do_not_mean_your_internet_is_down():
    public = [ResolverAnswer("1.1.1.1", False, rcode=3, error_kind="nxdomain")]
    rep = judged(dns=DnsResult(False, error_kind="nxdomain", error="x", public=public), tcp=[], reference=BLOCKED_REFS)
    assert rep.verdict.culprit is Culprit.WEBSITE


@pytest.mark.parametrize("port", [25, 445])
def test_a_commonly_blocked_port_is_not_blamed_on_the_server(port):
    rep = judged(tcp=[tcp_dead(port=port)], reference=[ReferenceResult("1.1.1.1:443", True, 10.0, 0.0)])
    assert rep.verdict.culprit is Culprit.UNKNOWN and str(port) in rep.verdict.advice


@pytest.mark.parametrize("address", ["::1", "fd00::5", "192.168.1.9", "127.0.0.1"])
def test_a_dead_local_address_is_not_a_missing_ip_family(address):
    rep = judged(
        dns=DnsResult(True, [address], skipped=True),
        tcp=[tcp_dead(address, "unreachable")],
        local_ipv4=False,
        local_ipv6=False,
    )
    assert "LOCAL_NO_IPV6" not in codes(rep) and "TCP_UNREACHABLE" in codes(rep)


def test_clock_difference_from_one_server_is_not_pinned_on_your_clock():
    service = ServiceResult("ntp", True, IP, 123, "udp", details={"clock_offset_s": "90.0"})
    rep = judged(tcp=[], service=service)
    assert rep.verdict.culprit is Culprit.UNKNOWN


def test_udp_targets_do_not_claim_that_tcp_works():
    from netdoctor.models import IcmpResult

    service = ServiceResult("ntp", True, IP, 123, "udp")
    rep = judged(tcp=[], service=service, icmp=IcmpResult(True, sent=5, received=0, loss_pct=100.0))
    assert not any("TCP works" in f.message for f in rep.findings)


def test_dns_answers_are_not_verified_on_a_port_without_tls(monkeypatch):
    called = []
    dns = DnsResult(True, ["127.0.0.1"], 1.0, public=[ResolverAnswer("doh:x", True, [IP], transport="doh")])
    monkeypatch.setattr(runner.dns_check, "check_dns", lambda t, c: dns)
    monkeypatch.setattr(runner.verify_check, "verify_addresses", lambda *a: called.append(a) or {})
    runner.diagnose("ssh://x.test", Config(icmp=False, reference=(), samples=1, timeout=0.5))
    assert not called


# ------------------------------------------------------------------ services
def dns_reply(rcode: int) -> bytes:
    request, state = udp.DNS.request()
    return udp.DNS.parse(request[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, 0, 0, 0), state)


def test_a_failing_dns_server_is_not_healthy():
    with pytest.raises(ProbeError):
        dns_reply(2)


def test_a_dns_server_that_refuses_the_test_question_says_so():
    assert "refused" in dns_reply(5).details["note"]


@pytest.mark.parametrize("status,healthy", [(200, True), (405, True), (503, False), (603, False)])
def test_sip_status_is_judged(status, healthy):
    request, state = udp.SIP.request()
    call_id = next(x for x in request.split(b"\r\n") if x.lower().startswith(b"call-id"))
    reply = b"SIP/2.0 %d X\r\n" % status + call_id + b"\r\n\r\n"
    if healthy:
        udp.SIP.parse(reply, state)
    else:
        with pytest.raises(ProbeError):
            udp.SIP.parse(reply, state)


@pytest.mark.parametrize("leap,stratum", [(3, 2), (0, 16)])
def test_an_unsynchronised_time_server_is_not_trusted(leap, stratum):
    request, state = udp.NTP.request()
    stamp = struct.pack("!II", 4_000_000_000, 0)
    reply = bytes([(leap << 6) | 0x24, stratum]) + b"\x00" * 22 + request[40:48] + stamp + stamp
    with pytest.raises(ProbeError):
        udp.NTP.parse(reply, state)


def test_strange_digits_in_a_greeting_are_just_the_wrong_protocol():
    with server(lambda c: c.sendall("\u00b2\u00b2\u00b2 x\r\n".encode())) as port:
        rep = runner.diagnose(f"smtp://127.0.0.1:{port}", CFG)
    assert rep.service.error_kind == "wrong_protocol"


# ------------------------------------------------------------------ hostile servers
def drip(conn):
    conn.recv(4096)
    conn.sendall(b"HTTP/1.1 200 OK\r\nX: ")
    for _ in range(100):
        time.sleep(0.1)
        conn.sendall(b"a")


def test_a_server_that_drips_headers_cannot_hang_the_run():
    with server(drip) as port:
        started = time.monotonic()
        result = http_check.fetch("http", "127.0.0.1", port, "/", Config(timeout=0.5))
    assert time.monotonic() - started < 3 and not result.ok and result.error_kind == "timeout"


def test_the_audit_cannot_be_hung_either():
    with server(drip) as port:
        started = time.monotonic()
        with pytest.raises(OSError):
            security._get("http", "127.0.0.1", port, "/", Config(timeout=0.5))
    assert time.monotonic() - started < 3


def test_a_broken_redirect_location_is_reported_cleanly():
    with server(responder(b"HTTP/1.1 302 F\r\nLocation: http://[\r\nContent-Length: 0\r\n\r\n")) as port:
        result = http_check.fetch("http", "127.0.0.1", port, "/", Config(timeout=1))
    assert result.error_kind == "bad_redirect"


def test_markdown_reports_cannot_be_injected_into():
    evil = "![p](http://attacker.test/p) <img src=x> \\| `x`"
    rep = judged(http=HttpResult(True, "https", status=500, reason=evil))
    text = render_markdown(SessionReport("x", "now", [rep]))
    assert "![p](" not in text and "<img" not in text and "\\\\\\|" in text


# ------------------------------------------------------------------ audit
def audit_of(monkeypatch, target, http, get, **cfg):
    from netdoctor.target import parse_target

    monkeypatch.setattr(security, "_get", get)
    monkeypatch.setattr(security, "tls_items", lambda *a: [])
    rep = TargetReport(target, "x.test", http=http, dns=DnsResult(True, [IP]))
    return security.run_audit(parse_target(target), rep, Config(**{"dns_compare": False, **cfg}))


PLAIN = HttpResult(True, "http", "http://x.test/", 200, hops=[HttpHop("http://x.test/", 200, "OK", 1, 1)])


def test_audit_does_not_claim_no_https_without_trying(monkeypatch):
    def get(scheme, *a):
        if scheme == "https":
            return 200, [("Strict-Transport-Security", "max-age=63072000")]
        return 200, []

    items = audit_of(monkeypatch, "http://x.test", PLAIN, get)
    assert not any(i.title == "The site is served without HTTPS" for i in items)
    assert any(i.id == "hsts" and i.grade == "pass" for i in items)


def test_audit_does_not_grade_the_headers_of_an_error_page(monkeypatch):
    page = HttpResult(True, "https", "https://x.test/", 403, hops=[HttpHop("https://x.test/", 403, "No", 1, 1)])
    items = audit_of(monkeypatch, "https://x.test", page, lambda *a: (403, []))
    headers = [i for i in items if i.area == "http" and i.id != "https-redirect"]
    assert headers and all(i.grade == "unknown" for i in headers)


def test_audit_says_when_dns_was_not_tested(monkeypatch):
    items = audit_of(monkeypatch, "https://x.test", None, lambda *a: (200, []))
    assert {i.id for i in items if i.area == "dns" and i.grade == "unknown"} >= {"dnssec", "caa", "spf", "dmarc"}


def fake_dns(monkeypatch, table):
    def query(server, name, rtype, timeout, port=53):
        return security.records.Answer(0, False, table.get((name, rtype), []))

    monkeypatch.setattr(security.records, "query", query)


def grades(items):
    return {i.id: i.grade for i in items}


def test_an_unvalidating_resolver_does_not_mean_unsigned(monkeypatch):
    fake_dns(monkeypatch, {("x.test", security.records.DS): ["12345"]})
    assert grades(security.dns_items("x.test", ["10.0.0.1"], 1))["dnssec"] == "unknown"


def test_dmarc_subdomain_policy_is_honoured(monkeypatch):
    fake_dns(monkeypatch, {("_dmarc.x.test", security.records.TXT): ["v=DMARC1; p=reject; sp=none"]})
    assert grades(security.dns_items("mail.x.test", ["10.0.0.1"], 1))["dmarc"] == "warn"
    assert grades(security.dns_items("x.test", ["10.0.0.1"], 1))["dmarc"] == "pass"


def test_port_results_name_the_address_that_was_scanned(http_server):
    rep = runner.diagnose(f"http://127.0.0.1:{http_server}/ok", Config(**{**CFG.__dict__, "ports": (http_server,)}))
    from netdoctor.report import ports_text

    assert "127.0.0.1" in ports_text(rep)


# ------------------------------------------------------------------ internet check and CLI
def passing(*a, **k):
    from netdoctor.models import AuditItem

    return AuditItem("captive-portal", "connection", "pass", "No login page in the way", "", "")


def test_blocked_reference_addresses_with_working_web_is_not_an_outage(monkeypatch):
    monkeypatch.setattr(local, "probe", lambda *a: tcp_dead())
    monkeypatch.setattr(local, "_captive", passing)
    result = local.check_internet(Config(timeout=1), names=("localhost",), time_server=None)
    assert result.ok


def test_packet_loss_shows_in_the_headline(monkeypatch):
    lossy = TcpResult(443, IP, "ipv4", 5, 3, 40.0, avg_ms=20.0)
    monkeypatch.setattr(local, "probe", lambda *a: lossy)
    monkeypatch.setattr(local, "_captive", passing)
    result = local.check_internet(Config(timeout=1), names=("localhost",), time_server=None)
    assert "40% loss" in result.explain()


@pytest.mark.parametrize(
    "culprit,grade,code", [(Culprit.NONE, "pass", 0), (Culprit.UNKNOWN, "pass", 1), (Culprit.YOUR_DNS, "fail", 3)]
)
def test_internet_check_exit_codes_and_output_file(monkeypatch, tmp_path, culprit, grade, code):
    from netdoctor.models import AuditItem

    report = ConnectionReport([AuditItem("x", "connection", grade, "t", "", "")], Verdict(culprit, "low", "h.", ""))
    monkeypatch.setattr(local, "check_internet", lambda cfg: report)
    out = tmp_path / "r.json"
    assert cli.main(["--check-internet", "--json", "-o", str(out)]) == code
    assert json.loads(out.read_text())["verdict"]["culprit"] == culprit.value


def test_ctrl_c_at_the_prompt_exits_quietly(monkeypatch, capsys):
    class Terminal:
        def isatty(self):
            return True

        def readline(self):
            raise KeyboardInterrupt

    monkeypatch.setattr(cli.sys, "stdin", Terminal())
    assert cli.main([]) == 130


def test_untested_items_do_not_say_it_twice():
    from netdoctor.models import AuditItem
    from netdoctor.report import audit_text

    assert audit_text(AuditItem("x", "dns", "unknown", "CAA was not tested")) == "CAA was not tested"
    assert audit_text(AuditItem("x", "dns", "unknown", "CAA")) == "CAA (not tested)"
