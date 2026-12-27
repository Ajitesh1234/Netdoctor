"""Regression tests for verdicts that were wrong on healthy systems (or missed real faults)."""

from __future__ import annotations

import contextlib
import errno
import http.server
import socket
import threading
import time

from netdoctor import runner
from netdoctor.analysis import analyze
from netdoctor.checks import http as http_check
from netdoctor.checks import tcp as tcp_check
from netdoctor.config import Config
from netdoctor.models import (
    DnsResult,
    HttpHop,
    HttpResult,
    IcmpResult,
    ResolverAnswer,
    Severity,
    Status,
    TargetReport,
    TcpResult,
    TlsResult,
)

V4, V6 = "93.184.216.34", "2606:2800:220:1::1"


def ok_tcp(addr=V4, port=443, **kw):
    return TcpResult(port, addr, "ipv6" if ":" in addr else "ipv4", 5, 5, 0.0, avg_ms=20.0, jitter_ms=1.0, **kw)


def dead_tcp(addr, port=443, kind="timeout"):
    return TcpResult(port, addr, "ipv6" if ":" in addr else "ipv4", 5, 0, 100.0, error="e", error_kind=kind)


def analysed(**kw):
    rep = TargetReport("x", "x.test")
    rep.dns = kw.pop("dns", DnsResult(True, [V4], 10.0))
    rep.tcp = kw.pop("tcp", [ok_tcp()])
    for key, value in kw.items():
        setattr(rep, key, value)
    analyze(rep, Config())
    return rep


def finding(rep, code):
    return next((f for f in rep.findings if f.code == code), None)


# ------------------------------------------------------------------ 1. network without IPv6
def test_missing_local_ipv6_is_not_blamed_on_the_site():
    rep = analysed(
        dns=DnsResult(True, [V4, V6], 10.0), tcp=[ok_tcp(), dead_tcp(V6, kind="unreachable")], local_ipv6=False
    )
    assert rep.status is Status.HEALTHY
    assert finding(rep, "IP_FAMILY_BROKEN") is None
    assert finding(rep, "LOCAL_NO_IPV6").severity is Severity.INFO


def test_broken_ipv6_is_still_reported_when_the_network_has_ipv6():
    rep = analysed(dns=DnsResult(True, [V4, V6], 10.0), tcp=[ok_tcp(), dead_tcp(V6)], local_ipv6=True)
    assert finding(rep, "IP_FAMILY_BROKEN").severity is Severity.WARNING


def test_ipv6_only_site_from_ipv4_only_network_names_the_local_network():
    rep = analysed(dns=DnsResult(True, [V6], 10.0), tcp=[dead_tcp(V6, kind="unreachable")], local_ipv6=False)
    assert rep.status is Status.FAILING
    assert finding(rep, "LOCAL_NO_IPV6").severity is Severity.CRITICAL
    assert finding(rep, "TCP_UNREACHABLE") is None


# ------------------------------------------------------------------ 2. resent packets
def _probe_with_delays(monkeypatch, delays):
    clock = {"now": 0.0}
    waits = iter(delays)

    def fake_connect(address, timeout=None):
        clock["now"] += next(waits)
        return contextlib.nullcontext()

    monkeypatch.setattr(tcp_check.socket, "create_connection", fake_connect)
    monkeypatch.setattr(tcp_check.time, "perf_counter", lambda: clock["now"])
    monkeypatch.setattr(tcp_check.time, "sleep", lambda s: None)
    return tcp_check.probe(V4, 443, len(delays), 5)


def test_a_resent_syn_is_counted_as_loss_not_jitter(monkeypatch):
    result = _probe_with_delays(monkeypatch, [0.02, 0.02, 1.02, 0.02, 0.02])
    assert result.retransmits == 1
    assert result.avg_ms < 25 and result.jitter_ms < 5
    rep = analysed(tcp=[result])
    assert finding(rep, "HIGH_JITTER") is None and finding(rep, "HIGH_LATENCY") is None
    assert finding(rep, "TCP_PACKET_LOSS") is not None


def test_a_twice_resent_syn_is_detected(monkeypatch):
    assert _probe_with_delays(monkeypatch, [0.05, 3.07, 0.05]).retransmits == 1


def test_a_slow_but_steady_link_has_no_retransmits(monkeypatch):
    result = _probe_with_delays(monkeypatch, [1.02, 1.03, 1.01, 1.02])
    assert result.retransmits == 0 and result.avg_ms > 1000


def test_ordinary_variation_is_not_a_retransmit(monkeypatch):
    assert _probe_with_delays(monkeypatch, [0.02, 0.30, 0.55, 0.02]).retransmits == 0


# ------------------------------------------------------------------ 3. CDN answers vs DNS tampering
def _dns(system, plain, doh, verified):
    return DnsResult(
        True,
        [system],
        10.0,
        public=[
            ResolverAnswer("1.1.1.1", True, [plain]),
            ResolverAnswer("doh:dns.google", True, [doh], transport="doh"),
        ],
        verified=verified,
    )


def test_different_cdn_addresses_with_valid_certificates_are_normal():
    good = {"13.32.1.1": "valid", "18.64.2.2": "valid", "108.138.3.3": "valid"}
    rep = analysed(dns=_dns("13.32.1.1", "18.64.2.2", "108.138.3.3", good), tcp=[ok_tcp("13.32.1.1")])
    assert rep.status is Status.HEALTHY
    assert finding(rep, "DNS_TAMPERING_SUSPECTED") is None
    assert finding(rep, "DNS_MISMATCH").severity is Severity.INFO


def test_address_with_an_invalid_certificate_is_confident_tampering():
    seen = {"6.6.6.6": "invalid", "108.138.3.3": "valid"}
    rep = analysed(dns=_dns("6.6.6.6", "6.6.6.6", "108.138.3.3", seen), tcp=[ok_tcp("6.6.6.6")])
    assert finding(rep, "DNS_TAMPERING_SUSPECTED").confidence == "high"


def test_a_site_whose_certificate_is_bad_everywhere_is_not_tampering():
    seen = {"13.32.1.1": "invalid", "108.138.3.3": "invalid"}
    rep = analysed(dns=_dns("13.32.1.1", "13.32.1.1", "108.138.3.3", seen), tcp=[ok_tcp("13.32.1.1")])
    assert finding(rep, "DNS_TAMPERING_SUSPECTED") is None


def test_unverifiable_disagreement_is_reported_with_low_confidence():
    rep = analysed(dns=_dns("6.6.6.6", "6.6.6.6", "108.138.3.3", {}), tcp=[ok_tcp("6.6.6.6")])
    assert finding(rep, "DNS_TAMPERING_SUSPECTED").confidence == "low"


# ------------------------------------------------------------------ 4. slow page behind a redirect
def test_slow_final_page_after_a_fast_redirect_is_reported():
    hops = [HttpHop("https://x/", 302, "Found", 5, 10), HttpHop("https://x/b", 200, "OK", 5, 2500)]
    res = HttpResult(True, "https", "https://x/b", 200, "OK", 5, 2500, 2600, hops=hops)
    assert finding(analysed(http=res), "SLOW_RESPONSE") is not None


class _SlowAfterRedirect(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        if self.path == "/":
            self.send_response(302)
            self.send_header("Location", "/slow")
        else:
            time.sleep(0.3)
            self.send_response(200)
        self.send_header("Content-Length", "0")
        self.end_headers()


def test_reported_ttfb_is_the_page_that_was_served():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SlowAfterRedirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = http_check.fetch("http", "127.0.0.1", srv.server_address[1], "/", Config())
    finally:
        srv.shutdown()
        srv.server_close()
    assert res.ttfb_ms >= 280


def test_redirect_from_https_to_http_is_flagged():
    hops = [HttpHop("https://x/", 302, "Found", 5, 10), HttpHop("http://x/", 200, "OK", 5, 10)]
    res = HttpResult(True, "https", "http://x/", 200, "OK", 5, 10, 30, hops=hops)
    assert finding(analysed(http=res), "HTTP_INSECURE_REDIRECT") is not None


# ------------------------------------------------------------------ 5. short-lived certificates
def _cert(not_before, not_after, days_left):
    return TlsResult(True, not_before=not_before, not_after=not_after, days_to_expiry=days_left)


def test_fresh_six_day_certificate_is_healthy():
    tls = _cert("2026-12-25T00:00:00Z", "2026-12-31T16:00:00Z", 6.0)
    assert finding(analysed(tls=tls), "TLS_EXPIRING_SOON") is None


def test_six_day_certificate_about_to_lapse_is_reported():
    tls = _cert("2026-12-20T00:00:00Z", "2026-12-26T16:00:00Z", 1.0)
    assert finding(analysed(tls=tls), "TLS_EXPIRING_SOON") is not None


def test_ninety_day_certificate_keeps_the_configured_window():
    tls = _cert("2026-10-10T00:00:00Z", "2027-01-08T00:00:00Z", 13.0)
    assert finding(analysed(tls=tls), "TLS_EXPIRING_SOON") is not None


# ------------------------------------------------------------------ 6. several addresses
def test_every_address_is_probed_up_to_the_limit():
    addresses = ["10.0.0.1", "10.0.0.2", "10.0.0.3", "2001:db8::1", "2001:db8::2"]
    assert runner._representatives(addresses, 2) == ["10.0.0.1", "10.0.0.2", "2001:db8::1", "2001:db8::2"]


def test_one_dead_server_among_several_is_reported():
    rep = analysed(dns=DnsResult(True, [V4, "93.184.216.35"], 5.0), tcp=[ok_tcp(), dead_tcp("93.184.216.35")])
    assert finding(rep, "SOME_ADDRESSES_DOWN") is not None
    assert finding(rep, "IP_FAMILY_BROKEN") is None


# ------------------------------------------------------------------ ping loss while real traffic is clean
def test_ping_loss_alone_does_not_degrade_a_site_whose_connections_are_clean():
    rep = analysed(icmp=IcmpResult(True, sent=5, received=4, loss_pct=20.0))
    assert finding(rep, "ICMP_PACKET_LOSS").severity is Severity.INFO
    assert rep.status is Status.HEALTHY


def test_windows_network_unreachable_code_is_classified():
    from netdoctor.checks.util import classify_exception

    exc = OSError("unreachable")
    exc.errno = getattr(errno, "WSAENETUNREACH", 10051)
    exc2 = OSError(errno.ENETUNREACH, "x")
    assert classify_exception(exc2) == "unreachable"
    assert classify_exception(exc) == "unreachable"
    assert socket  # imported for platform parity


def test_metrics_stay_unique_with_several_addresses():
    from netdoctor.metrics import render_prometheus
    from netdoctor.models import SessionReport

    rep = analysed(dns=DnsResult(True, [V4, "93.184.216.35"], 5.0), tcp=[ok_tcp(), ok_tcp("93.184.216.35")])
    text = render_prometheus(SessionReport("x", "now", [rep]))
    series = [line.rsplit(" ", 1)[0] for line in text.splitlines() if line and not line.startswith("#")]
    assert len(series) == len(set(series))


# ------------------------------------------------------------------ local names
def test_localhost_is_not_called_dns_blocking():
    rep = TargetReport("x", "localhost")
    rep.dns = DnsResult(True, ["127.0.0.1"], 1.0)
    rep.tcp = [ok_tcp("127.0.0.1")]
    analyze(rep, Config())
    assert finding(rep, "DNS_SINKHOLE") is None and rep.status is Status.HEALTHY


def test_local_names_are_never_sent_to_public_resolvers(monkeypatch):
    from netdoctor.checks import dns as dns_check
    from netdoctor.target import parse_target

    asked = []
    monkeypatch.setattr(dns_check, "query_resolver", lambda server, host, timeout: asked.append(host))
    for name in ("localhost", "printer.local", "nas", "db.internal", "router.home.arpa"):
        assert dns_check.check_dns(parse_target(name), Config(timeout=2)).public == []
    assert asked == []
