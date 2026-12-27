"""'Whose fault is it?' - one culprit, a confidence level and the evidence behind it."""

from __future__ import annotations

import pytest

from netdoctor import runner
from netdoctor.analysis import analyze
from netdoctor.config import Config
from netdoctor.models import (
    Culprit,
    DnsResult,
    HttpHop,
    HttpResult,
    ReferenceResult,
    ResolverAnswer,
    TargetReport,
    TcpResult,
    TlsResult,
)
from netdoctor.verdict import decide

IP = "93.184.216.34"


def tcp(ok=True, kind="timeout", avg=20.0):
    if ok:
        return TcpResult(443, IP, "ipv4", 5, 5, 0.0, avg_ms=avg, jitter_ms=1.0)
    return TcpResult(443, IP, "ipv4", 5, 0, 100.0, error="e", error_kind=kind)


def refs(ok=True, avg=15.0, loss=0.0):
    return [ReferenceResult(e, ok, avg if ok else None, loss if ok else 100.0) for e in ("1.1.1.1:443", "8.8.8.8:443")]


def judged(references=(), **kw):
    rep = TargetReport("x", "x.test")
    rep.dns = kw.pop("dns", DnsResult(True, [IP], 10.0))
    rep.tcp = kw.pop("tcp", [tcp()])
    for key, value in kw.items():
        setattr(rep, key, value)
    rep.reference = list(references)
    analyze(rep, Config())
    return decide(rep)


def dns_fail(kind, public=()):
    return DnsResult(False, error="e", error_kind=kind, public=list(public))


PUBLIC_OK = ResolverAnswer("1.1.1.1", True, [IP])
PUBLIC_NX = ResolverAnswer("1.1.1.1", False, rcode=3, error_kind="nxdomain")


def http(status, ttfb=50.0):
    return HttpResult(
        True, "https", "https://x/", status, "R", 5, ttfb, ttfb, hops=[HttpHop("https://x/", status, "R", 5, ttfb)]
    )


CASES = [
    ("healthy", {}, Culprit.NONE, "high"),
    ("internet down", {"tcp": [tcp(False)], "references": refs(False)}, Culprit.YOUR_NETWORK, "high"),
    ("name really does not exist", {"dns": dns_fail("nxdomain", [PUBLIC_NX])}, Culprit.WEBSITE, "high"),
    ("blocked by local resolver", {"dns": dns_fail("nxdomain", [PUBLIC_OK])}, Culprit.YOUR_DNS, "high"),
    ("local resolver silent", {"dns": dns_fail("timeout", [PUBLIC_OK])}, Culprit.YOUR_DNS, "high"),
    ("server refuses", {"tcp": [tcp(False, "refused")], "references": refs()}, Culprit.WEBSITE, "high"),
    ("server silent, others fine", {"tcp": [tcp(False)], "references": refs()}, Culprit.WEBSITE, "medium"),
    ("server silent, nothing to compare", {"tcp": [tcp(False)]}, Culprit.UNKNOWN, "low"),
    (
        "no route to this server only",
        {"tcp": [tcp(False, "unreachable")], "references": refs()},
        Culprit.PATH,
        "medium",
    ),
    ("certificate expired", {"tls": TlsResult(False, error_kind="cert_expired")}, Culprit.WEBSITE, "high"),
    ("handshake reset", {"tls": TlsResult(False, error_kind="reset")}, Culprit.PATH, "low"),
    ("server error", {"http": http(503)}, Culprit.WEBSITE, "high"),
    ("slow server, fast network", {"http": http(200, 4000)}, Culprit.WEBSITE, "high"),
    ("slow everywhere", {"tcp": [tcp(avg=900)], "references": refs(avg=800)}, Culprit.YOUR_NETWORK, "medium"),
    ("slow to this site only", {"tcp": [tcp(avg=900)], "references": refs()}, Culprit.PATH, "medium"),
]


@pytest.mark.parametrize("name,setup,culprit,confidence", CASES, ids=[c[0] for c in CASES])
def test_culprit(name, setup, culprit, confidence):
    verdict = judged(**dict(setup))
    assert (verdict.culprit, verdict.confidence) == (culprit, confidence), verdict


def test_verdict_explains_itself_in_plain_words():
    v = judged(tcp=[tcp(False, "refused")], references=refs())
    assert v.headline and v.advice
    assert any("1.1.1.1" in line or "other sites" in line.lower() for line in v.evidence)


# ------------------------------------------------------------------ when reference sites are contacted
def _run(monkeypatch, cfg, addresses, alive):
    called = []
    monkeypatch.setattr(runner.dns_check, "check_dns", lambda t, c: DnsResult(True, addresses, 1.0))
    monkeypatch.setattr(runner.netenv, "has_route", lambda f: True)

    def probe(address, port, samples, timeout):
        called.append(f"{address}:{port}")
        if alive:
            return TcpResult(port, address, "ipv4", samples, samples, 0.0, avg_ms=10, jitter_ms=1)
        return TcpResult(port, address, "ipv4", samples, 0, 100.0, error="e", error_kind="timeout")

    monkeypatch.setattr(runner.tcp_check, "probe", probe)
    monkeypatch.setattr(runner.tls_check, "check_tls", lambda *a: TlsResult(True, days_to_expiry=80))
    monkeypatch.setattr(runner.http_check, "check_http", lambda t, c: http(200))
    rep = runner.diagnose("https://x.test", cfg)
    return rep, called


def test_healthy_target_contacts_no_reference_site(monkeypatch):
    rep, called = _run(monkeypatch, Config(icmp=False), [IP], alive=True)
    assert "1.1.1.1:443" not in called and rep.verdict.culprit is Culprit.NONE


def test_failing_target_is_compared_with_reference_sites(monkeypatch):
    rep, called = _run(monkeypatch, Config(icmp=False), [IP], alive=False)
    assert "1.1.1.1:443" in called and rep.verdict.culprit is Culprit.YOUR_NETWORK


@pytest.mark.parametrize("cfg", [Config(icmp=False, reference=()), Config(icmp=False, dns_compare=False)])
def test_reference_sites_can_be_switched_off(monkeypatch, cfg):
    _, called = _run(monkeypatch, cfg, [IP], alive=False)
    assert "1.1.1.1:443" not in called


def test_private_targets_are_never_compared_with_public_sites(monkeypatch):
    _, called = _run(monkeypatch, Config(icmp=False), ["10.1.2.3"], alive=False)
    assert "1.1.1.1:443" not in called


def test_a_name_that_does_not_exist_is_not_described_as_a_broken_website():
    v = judged(dns=dns_fail("nxdomain", [PUBLIC_NX]))
    assert v.headline == "This address does not exist."
    assert "spelling" in v.advice.lower()
