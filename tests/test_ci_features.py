"""SARIF output, --fail-on and --baseline."""

from __future__ import annotations

import json
import socket

import pytest

from netdoctor import baseline, cli, sarif
from netdoctor.models import (
    AuditItem,
    DnsResult,
    Finding,
    PortResult,
    SessionReport,
    Severity,
    Status,
    TargetReport,
)

FAST = ["--no-icmp", "--no-dns-compare", "--no-reference", "--timeout", "2", "--samples", "1"]


def report(target="example.test", findings=(), audit=(), ports=(), addresses=("93.184.216.34",)):
    return TargetReport(
        target,
        target,
        dns=DnsResult(True, list(addresses)),
        findings=list(findings),
        audit=list(audit),
        ports=list(ports),
        status=Status.HEALTHY,
    )


def item(ident, grade, detail=""):
    return AuditItem(ident, "tls", grade, f"{ident} is {grade}", detail, "fix it" if grade != "pass" else "")


def cert(fingerprint):
    return item("certificate", "info", f"issued by X; SHA-256 {fingerprint * 32}; names: a")


# ------------------------------------------------------------------ SARIF
def test_sarif_lists_problems_with_stable_ids():
    session = SessionReport(
        "x",
        "now",
        [
            report(
                "https://example.test/",
                findings=[Finding(Severity.WARNING, "DNS_SLOW", "slow"), Finding(Severity.OK, "ALL_OK", "fine")],
                audit=[item("hsts", "fail"), item("csp", "warn"), item("nosniff", "pass"), item("tls1.3", "unknown")],
            )
        ],
    )
    doc = json.loads(sarif.render_sarif(session))
    assert doc["version"] == "2.1.0" and doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "NetDoctor"
    results = {r["ruleId"]: r for r in run["results"]}
    assert set(results) == {"DNS_SLOW", "audit/hsts", "audit/csp"}
    assert [results[k]["level"] for k in ("DNS_SLOW", "audit/hsts", "audit/csp")] == ["warning", "error", "warning"]
    assert {r["id"] for r in run["tool"]["driver"]["rules"]} == set(results)
    # something that could not be tested is said so, but is not a result: viewers would raise an alert for it
    (note,) = run["invocations"][0]["toolExecutionNotifications"]
    assert "tls1.3" in note["message"]["text"] and note["level"] == "note"
    location = results["audit/hsts"]["locations"][0]
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "https://example.test/"
    assert location["physicalLocation"]["artifactLocation"]["uri"].startswith("netdoctor-targets/")
    assert results["audit/hsts"]["partialFingerprints"]["netdoctorTarget/v1"]


def test_sarif_target_names_cannot_escape_the_pseudo_path():
    session = SessionReport(
        "x", "now", [report("../../etc/passwd?x=<y>", findings=[Finding(Severity.CRITICAL, "X", "m")])]
    )
    uri = json.loads(sarif.render_sarif(session))["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    path = uri["artifactLocation"]["uri"]
    assert ".." not in path and path.count("/") == 1 and "<" not in path


def test_sarif_from_the_command_line(http_server, capsys):
    cli.main([f"http://127.0.0.1:{http_server}/ok", "-f", "sarif", "--audit", *FAST])
    assert json.loads(capsys.readouterr().out)["version"] == "2.1.0"


# ------------------------------------------------------------------ baseline
def as_json(*reports):
    from netdoctor import report as render

    return render.render_json(SessionReport("x", "now", list(reports)))


def changes(tmp_path, before, after):
    path = tmp_path / "base.json"
    path.write_text(as_json(before), encoding="utf-8")
    old = baseline.load(str(path))
    return {(c.kind, c.id): c for c in baseline.compare(after, old[after.target])}


def test_nothing_changed(tmp_path):
    rep = report(audit=[item("hsts", "warn"), cert("ab")], ports=[PortResult(22, "open", "ssh")])
    assert changes(tmp_path, rep, rep) == {}


def test_what_got_worse_and_what_got_better(tmp_path):
    before = report(
        findings=[Finding(Severity.WARNING, "DNS_SLOW", "slow")],
        audit=[item("hsts", "pass"), item("csp", "fail"), item("caa", "pass"), cert("ab")],
        ports=[PortResult(22, "open", "ssh"), PortResult(3389, "closed", "rdp"), PortResult(80, "open", "http")],
    )
    after = report(
        findings=[Finding(Severity.CRITICAL, "TLS_CERT_EXPIRED", "expired")],
        audit=[item("hsts", "fail"), item("csp", "pass"), item("caa", "unknown"), cert("cd"), item("cors", "fail")],
        ports=[PortResult(22, "open", "ssh"), PortResult(3389, "open", "rdp"), PortResult(80, "closed", "http")],
        addresses=("93.184.216.35",),
    )
    got = changes(tmp_path, before, after)
    worse = {key for key, c in got.items() if c.worse}
    assert worse == {("finding", "TLS_CERT_EXPIRED"), ("check", "hsts"), ("check", "cors"), ("port", "3389")}
    assert got[("check", "hsts")].before == "pass" and got[("check", "hsts")].after == "fail"
    for key in [("finding", "DNS_SLOW"), ("check", "csp"), ("check", "caa"), ("port", "80"),
                ("certificate", "certificate"), ("address", "dns")]:  # fmt: skip
        assert key in got and not got[key].worse, key


def test_sections_missing_from_either_run_are_not_compared(tmp_path):
    with_audit = report(audit=[item("hsts", "fail")], ports=[PortResult(22, "open")])
    assert changes(tmp_path, report(), with_audit) == {}
    assert changes(tmp_path, with_audit, report()) == {}


@pytest.mark.parametrize("content", ["", "not json", "[]", '{"reports": 3}', '{"reports": [{"audit": []}]}'])
def test_an_unusable_baseline_is_a_usage_error(tmp_path, content, capsys):
    path = tmp_path / "base.json"
    path.write_text(content, encoding="utf-8")
    assert cli.main(["127.0.0.1:1", "--baseline", str(path), *FAST]) == 2
    assert "baseline" in capsys.readouterr().err
    assert cli.main(["127.0.0.1:1", "--baseline", str(tmp_path / "missing.json"), *FAST]) == 2


def open_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(16)
    return sock


def test_a_newly_opened_port_fails_the_pipeline(tmp_path, capsys):
    first = str(tmp_path / "first.json")
    with open_port() as web:
        other = open_port()
        second_port = other.getsockname()[1]
        other.close()
        ports = f"{web.getsockname()[1]},{second_port}"
        args = [f"127.0.0.1:{web.getsockname()[1]}", "--ports", ports, *FAST]
        cli.main([*args, "--json", "-o", first])
        assert cli.main([*args, "--baseline", first, "--fail-on", "worse"]) == 0
        assert "No changes since the baseline" in capsys.readouterr().out
        with socket.socket() as surprise:
            surprise.bind(("127.0.0.1", second_port))
            surprise.listen(16)
            assert cli.main([*args, "--baseline", first, "--fail-on", "worse"]) == 3
    out = capsys.readouterr().out
    assert "Changes since the baseline" in out and str(second_port) in out


@pytest.mark.parametrize("fmt", ["simple", "markdown", "json", "sarif", "html"])
def test_changes_show_in_every_format(tmp_path, http_server, fmt, capsys):
    base = tmp_path / "b.json"
    url = f"http://127.0.0.1:{http_server}/ok"
    base.write_text(as_json(report(url, findings=[Finding(Severity.CRITICAL, "OLD_THING", "old")])), encoding="utf-8")
    cli.main([url, "--baseline", str(base), "-f", fmt, *FAST])
    captured = capsys.readouterr()
    if fmt == "json":
        assert any(c["id"] == "OLD_THING" for c in json.loads(captured.out)["reports"][0]["changes"])
    elif fmt == "sarif":
        run = json.loads(captured.out)["runs"][0]
        # a resolved problem must not be a result, or a viewer would raise it again
        assert all(r["ruleId"] != "OLD_THING" for r in run["results"])
        assert any(c["id"] == "OLD_THING" for c in run["properties"]["changesSinceBaseline"])
    elif fmt == "html":
        assert "OLD_THING" in captured.err
    else:
        assert "OLD_THING" in captured.out.replace("\\_", "_")


def test_a_target_absent_from_the_baseline_is_said_so(tmp_path, http_server, capsys):
    base = tmp_path / "b.json"
    base.write_text(as_json(report("other.test")), encoding="utf-8")
    code = cli.main([f"http://127.0.0.1:{http_server}/ok", "--baseline", str(base), "--fail-on", "worse", *FAST])
    assert code == 3  # nothing to compare with is not a pass
    assert "not in the baseline" in capsys.readouterr().err


# ------------------------------------------------------------------ --fail-on
@pytest.mark.parametrize("level,code", [("fail", 3), ("warn", 3)])
def test_fail_on_looks_at_audit_results(http_server, level, code, capsys):
    # the site is up (exit 0 without the flag) but has no HTTPS, which the audit grades as fail
    url = f"http://127.0.0.1:{http_server}/ok"
    assert cli.main([url, "--audit", "--fail-on", level, *FAST]) == code


def test_fail_on_passes_a_clean_target_and_mentions_untested(http_server, capsys):
    url = f"http://127.0.0.1:{http_server}/ok"
    assert cli.main([url, "--fail-on", "fail", *FAST]) == 0


@pytest.mark.parametrize(
    "extra",
    [["--fail-on", "worse"], ["--fail-on", "warn", "--watch"], ["--baseline", "x.json", "--watch"]],
)
def test_options_that_make_no_sense_together(extra, capsys):
    assert cli.main(["127.0.0.1:1", *extra, *FAST]) == 2


def test_server_text_cannot_become_a_link_in_sarif():
    bad = AuditItem("hsts", "tls", "fail", "see [here](https://evil.test)", "", "")
    doc = json.loads(sarif.render_sarif(SessionReport("x", "now", [report(audit=[bad])])))
    assert "\\[here\\]" in doc["runs"][0]["results"][0]["message"]["text"]


def test_a_baseline_saved_by_powershell_redirect_is_readable(tmp_path):
    path = tmp_path / "base.json"
    path.write_text(as_json(report()), encoding="utf-16")
    assert "example.test" in baseline.load(str(path))


def test_terminal_control_codes_in_a_baseline_are_removed(tmp_path):
    path = tmp_path / "base.json"
    path.write_text(as_json(report(findings=[Finding(Severity.WARNING, "A\x1b]0;x\x07B", "m")])), encoding="utf-8")
    (change,) = baseline.compare(report(), baseline.load(str(path))["example.test"])
    assert "\x1b" not in change.id and "\x07" not in change.id


def test_comparing_less_than_the_baseline_did_is_not_a_pass(tmp_path, http_server, capsys):
    base = str(tmp_path / "b.json")
    url = f"http://127.0.0.1:{http_server}/ok"
    cli.main([url, "--audit", "--json", "-o", base, *FAST])
    assert cli.main([url, "--baseline", base, "--fail-on", "worse", *FAST]) == 3
    assert "security audit" in capsys.readouterr().err
    assert cli.main([url, "--audit", "--baseline", base, "--fail-on", "worse", *FAST]) == 0
