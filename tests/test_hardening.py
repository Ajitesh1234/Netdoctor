"""Cases where an earlier build could be talked into a wrong "pass"."""

from __future__ import annotations

import datetime
import io
import json

import pytest

from netdoctor import baseline, cli, mcp_server, netguard, runner, sarif, security
from netdoctor.config import Config
from netdoctor.models import (
    AuditItem,
    DnsResult,
    HttpHop,
    HttpResult,
    PortResult,
    SessionReport,
    Severity,
    TargetReport,
    TcpResult,
)
from netdoctor.target import parse_target
from test_audit import txt
from test_ci_features import as_json, item, report
from test_web_checks import MX, mail, records

NOW = datetime.datetime(2026, 12, 27, tzinfo=datetime.timezone.utc)


def grades(items):
    return {i.id: i.grade for i in items}


# ------------------------------------------------------------------ one bad input cannot empty the audit
def test_an_absurd_hsts_number_is_handled():
    got = grades(security.header_items([("Strict-Transport-Security", "max-age=" + "9" * 5000)]))
    assert got["hsts"] == "pass" and "csp" in got


def test_cookie_without_a_name_is_not_printed():
    items = security.header_items([("Set-Cookie", "s3cr3tSessionToken; Path=/")])
    assert "s3cr3t" not in str(items)


def test_a_crash_in_one_part_keeps_the_rest_and_is_not_a_pass(monkeypatch):
    def boom(*a):
        raise ValueError("boom")

    monkeypatch.setattr(security, "tls_items", lambda *a: [AuditItem("sslv3", "tls", "pass", "ok")])
    monkeypatch.setattr(security, "_page_items", boom)
    monkeypatch.setattr(security, "_redirect_item", lambda *a: AuditItem("https-redirect", "http", "pass", "ok"))
    rep = report()
    rep.http = HttpResult(True, hops=[HttpHop("https://example.test/", 200, "OK", 1, 1)])
    items = security.run_audit(parse_target("https://example.test/"), rep, Config(dns_compare=False))
    got = grades(items)
    assert got["sslv3"] == "pass" and got["https-redirect"] == "pass" and got["error-web"] == "unknown"
    rep.audit = items
    session = SessionReport("x", "now", [rep])
    assert cli._tripped(session, "fail", False) and cli._tripped(session, "warn", False)


def test_a_page_that_cannot_be_loaded_says_its_headers_were_not_graded(monkeypatch):
    monkeypatch.setattr(security, "tls_items", lambda *a: [])
    rep = report()
    rep.http = HttpResult(False, error_kind="timeout")
    got = grades(security.run_audit(parse_target("https://example.test/"), rep, Config(dns_compare=False)))
    assert got["headers"] == "unknown"


# ------------------------------------------------------------------ comparing less is not "nothing got worse"
def missing(before, after):
    old = json.loads(as_json(report(audit=before)))["reports"][0]
    return baseline.not_rechecked(report(audit=after), old)


def test_checks_that_can_no_longer_be_run_are_reported():
    before = [item("hsts", "pass"), item("cors", "pass"), item("certificate", "info"), item("cert-key", "pass")]
    (note,) = missing(before, [item("headers", "unknown"), item("certificate", "unknown")])
    assert all(name in note for name in ("hsts", "cors", "cert-key"))
    (note,) = missing([item("dnssec", "pass")], [item("dnssec", "unknown")])
    assert "dnssec" in note
    (note,) = missing([item("hsts", "pass"), item("caa", "pass")], [item("caa", "pass")])
    assert "hsts" in note


def test_things_that_legitimately_disappear_are_not_reported():
    before = [item("cookies", "warn"), item("port-3389", "fail"), item("chain-expiry", "warn"), item("hsts", "pass")]
    assert missing(before, [item("hsts", "pass")]) == []
    assert missing([item("mta-sts", "info"), item("hsts", "pass")], [item("hsts", "fail")]) == []


def test_information_that_can_no_longer_be_read_is_reported():
    (note,) = missing([item("cors", "info")], [item("cors", "unknown")])
    assert "cors" in note


def test_closing_an_exposed_port_is_not_a_missing_audit():
    before = report(audit=[item("port-5432", "fail")], ports=[PortResult(5432, "open", "postgres")])
    old = json.loads(as_json(before))["reports"][0]
    after = report(ports=[PortResult(5432, "closed", "postgres")])
    assert baseline.not_rechecked(after, old) == []


def test_a_full_audit_replaced_by_port_items_is_reported():
    old = json.loads(as_json(report(audit=[item("hsts", "pass"), item("port-22", "warn")])))["reports"][0]
    assert baseline.not_rechecked(report(audit=[item("port-22", "warn")]), old) == ["the security audit"]


def test_a_redirect_is_only_reported_when_there_was_one():
    from netdoctor import analysis

    up = TcpResult(80, "93.184.216.34", "ipv4", 1, 1, 0.0)
    rep = TargetReport("http://x.test/", "x.test", dns=DnsResult(True, ["93.184.216.34"]), tcp=[up])
    rep.http = HttpResult(False, error_kind="blocked")
    analysis.analyze(rep, Config())
    codes = [f.code for f in rep.findings]
    assert "ADDRESS_BECAME_PRIVATE" in codes and "HTTP_PRIVATE_REDIRECT" not in codes


@pytest.mark.parametrize("status", [400, 403, 404])
def test_trace_is_not_off_just_because_everything_is_being_turned_away(monkeypatch, status):
    assert probes(monkeypatch, lambda method: (status, [], b""))["http-trace"] == "unknown"


def test_sarif_does_not_call_something_unchanged_if_it_was_never_compared():
    rep = report(audit=[item("csp", "warn")])
    rep.changes, rep.compared = [], ["findings"]
    result = json.loads(sarif.render_sarif(SessionReport("x", "now", [rep])))["runs"][0]["results"][0]
    assert "baselineState" not in result
    rep.compared = ["findings", "audit"]
    result = json.loads(sarif.render_sarif(SessionReport("x", "now", [rep])))["runs"][0]["results"][0]
    assert result["baselineState"] == "unchanged"


# ------------------------------------------------------------------ a rejected probe proves nothing
def probes(monkeypatch, answer):
    monkeypatch.setattr(security, "_exchange", lambda *a, **k: answer(a[5] if len(a) > 5 else "GET"))
    return grades(security._probe_items("example.test", 443, "/", Config(), 200))


@pytest.mark.parametrize("status", [408, 429, 500, 503])
def test_cors_and_trace_are_unknown_when_the_server_turns_the_probe_away(monkeypatch, status):
    got = probes(monkeypatch, lambda method: (status, [], b""))
    assert got == {"cors": "unknown", "http-trace": "unknown", "security-txt": "unknown"}


@pytest.mark.parametrize("status", [200, 403, 405, 501])
def test_a_clear_refusal_of_trace_passes(monkeypatch, status):
    got = probes(monkeypatch, lambda method: (status if method == "TRACE" else 200, [], b""))
    assert got["http-trace"] == "pass" and got["cors"] == "pass"


def test_a_dangerous_cors_answer_counts_even_on_an_error_page(monkeypatch):
    bad = [("Access-Control-Allow-Origin", security.CORS_ORIGIN), ("Access-Control-Allow-Credentials", "true")]
    assert probes(monkeypatch, lambda method: (500, bad, b""))["cors"] == "fail"


# ------------------------------------------------------------------ MTA-STS
ZONE = {("example.test", records.MX): [MX], ("_mta-sts.example.test", records.TXT): [txt("v=STSv1; id=1")]}


def policy(status, body):
    return mail(ZONE, lambda *a: (status, body))["mta-sts"]


@pytest.mark.parametrize(
    "body",
    [
        b"mode: enforce\n",
        b"<html><body>\nmode: enforce\n</body></html>",
        b"version: STSv1\nmode: enforce\nmax_age: 86400\n",
        b"version: STSv1\nmode: enforce\nmx: a.example.test\n",
        b"version: STSv1\nmode: banana\nmx: a.example.test\nmax_age: 86400\n",
    ],
)
def test_an_invalid_policy_is_not_a_pass(body):
    assert policy(200, body) == "warn"


@pytest.mark.parametrize("status", [429, 500, 503])
def test_a_busy_policy_server_is_unknown(status):
    assert policy(status, b"") == "unknown"


# ------------------------------------------------------------------ private addresses
def test_a_name_with_a_private_address_among_public_ones_is_refused_up_front(monkeypatch):
    monkeypatch.setattr(runner.dns_check, "check_dns", lambda *a: DnsResult(True, ["93.184.216.34", "10.0.0.5"]))
    with pytest.raises(netguard.BlockedTargetError) as caught:
        runner.diagnose("https://mixed.test/", Config(public_only=True))
    assert "10.0.0.5" not in str(caught.value)


def test_a_name_that_turns_private_midway_is_not_called_a_tls_failure():
    from netdoctor import analysis
    from netdoctor.checks import tls

    result = tls.check_tls("127.0.0.1", 9, 1, limits=netguard.Limits(public_only=True))
    assert result.error_kind == "blocked"
    up = TcpResult(443, "93.184.216.34", "ipv4", 1, 1, 0.0)
    rep = TargetReport("x.test", "x.test", dns=DnsResult(True, ["93.184.216.34"]), tcp=[up], tls=result)
    analysis.analyze(rep, Config(), is_ip=False)
    assert not any(f.code.startswith("TLS_") and f.severity >= Severity.WARNING for f in rep.findings)
    assert any(f.code == "ADDRESS_BECAME_PRIVATE" for f in rep.findings) and rep.status.value != "healthy"


@pytest.mark.parametrize(
    "address", ["168.63.129.16", "fec0::1", "::127.0.0.1", "::a9fe:a9fe", "192.0.0.192", "::ffff:168.63.129.16"]
)
def test_more_addresses_that_are_not_public(address):
    assert not netguard.is_public(address)


@pytest.mark.parametrize("address", ["8.8.8.8", "93.184.216.34", "2606:4700::1111"])
def test_ordinary_addresses_stay_public(address):
    assert netguard.is_public(address)


# ------------------------------------------------------------------ hostile baseline files
def test_a_very_deeply_nested_baseline_is_refused_not_a_crash(tmp_path):
    path = tmp_path / "deep.json"
    deep = "[" * 3000 + "]" * 3000
    path.write_text('{"reports": [{"target": "a", "extra": ' + deep + "}]}", encoding="utf-8")
    with pytest.raises(ValueError, match="baseline"):
        baseline.load(str(path))


def test_broken_unicode_in_a_baseline_cannot_crash_the_report(tmp_path):
    path = tmp_path / "s.json"
    row = '{"id": "hsts", "grade": "\\ud800"}'
    path.write_text('{"reports": [{"target": "example.test", "audit": [' + row + "]}]}", encoding="utf-8")
    old = baseline.load(str(path))["example.test"]
    rep = report(audit=[item("hsts", "pass")])
    rep.changes = baseline.compare(rep, old)
    session = SessionReport("x", "now", [rep])
    from netdoctor import report as render

    render.render_json(session).encode("utf-8")
    sarif.render_sarif(session).encode("utf-8")


# ------------------------------------------------------------------ MCP
@pytest.mark.parametrize("number", [b"NaN", b"Infinity", b"1e999"])
def test_numbers_that_are_not_json_are_a_parse_error(number):
    line = b'{"jsonrpc":"2.0","id":' + number + b',"method":"ping"}\n'
    out = io.BytesIO()
    mcp_server.serve(mcp_server.Server(), io.BytesIO(line), out)
    assert json.loads(out.getvalue())["error"]["code"] == -32700
    assert b"NaN" not in out.getvalue() and b"Infinity" not in out.getvalue()


def test_a_negative_rate_limit_is_refused():
    with pytest.raises(ValueError, match="calls"):
        mcp_server.Server(calls_per_minute=-1)
    with pytest.raises(SystemExit):
        mcp_server.build_parser().parse_args(["--calls-per-minute", "-1"])
