"""Every graded check says what was observed and which published standard it is measured against."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from netdoctor import api, report, security, standards
from netdoctor.config import Config
from netdoctor.htmlreport import render_html
from netdoctor.models import AuditItem, PortResult, SessionReport, TargetReport
from netdoctor.sarif import render_sarif
from test_audit import BAD, GOOD, _name, dns_server, txt
from test_starttls import upgrading_server
from test_x509 import make_cert

QUIET = {"dns_compare": False, "icmp": False, "samples": 1, "reference": (), "timeout": 3.0}
SOURCE = Path(__file__).resolve().parent.parent / "src" / "netdoctor" / "security.py"


def by_id(items):
    return {i.id: i for i in items}


# ------------------------------------------------------------------ standards
def test_every_check_the_engine_can_make_names_a_standard():
    source = SOURCE.read_text(encoding="utf-8")
    idents = set(re.findall(r'(?:add|item|AuditItem)\(\s*"([a-z0-9][a-z0-9.\-]*)"', source))
    idents |= {"tls1.2", "tls1.3", "dnssec", "caa", "spf", "dmarc", "port-23", "port-3389"}
    idents -= {"pass", "warn", "fail", "info", "unknown"}  # helpers whose first argument is the grade
    assert len(idents) > 30, sorted(idents)  # the pattern still finds them
    missing = sorted(i for i in idents if not standards.references(i))
    assert not missing


def test_references_have_links_a_report_can_point_to():
    idents = ["old-tls", "hsts", "dmarc", "port-23", "starttls"]
    refs = [r for i in idents for r in standards.references(i)] + list(standards.STARTTLS.values())
    assert refs and all(standards.url(r).startswith("https://") for r in refs)


def test_an_item_picks_up_its_references_by_itself():
    assert "RFC 8996" in AuditItem("old-tls", "tls", "fail", "x").references
    assert AuditItem("error-tls", "tls", "unknown", "x").references == []


def test_forward_secrecy_cites_the_2026_standard_and_does_not_advise_dhe(tls_cert):
    assert "RFC 10015" in standards.references("forward-secrecy")
    source = SOURCE.read_text(encoding="utf-8")
    assert "ECDHE or DHE" not in source  # RFC 10015: finite-field DHE is deprecated too


# ------------------------------------------------------------------ evidence: web
def test_header_evidence_shows_what_was_sent_or_missing():
    items = by_id(security.header_items(BAD))
    assert items["hsts"].evidence == "no Strict-Transport-Security header"
    assert items["server-version"].evidence == "Server: Apache/2.4.1 (Unix)"
    good = by_id(security.header_items(GOOD))
    assert good["hsts"].evidence == "Strict-Transport-Security: max-age=31536000"
    assert "frame-ancestors 'none'" in good["csp"].evidence


@pytest.mark.parametrize("headers", [BAD, GOOD, [("Set-Cookie", "SECRETVALUE; Path=/")]])
def test_evidence_never_contains_a_cookie_value(headers):
    items = security.header_items(headers)
    assert "SECRETVALUE" not in json.dumps([(i.evidence, i.detail, i.title) for i in items])
    assert by_id(items)["cookies"].evidence.startswith("Set-Cookie: ")


def test_cors_evidence_shows_the_request_and_the_answer():
    found = security.cors_item(
        [("Access-Control-Allow-Origin", security.CORS_ORIGIN), ("Access-Control-Allow-Credentials", "true")]
    )
    assert found.evidence == (
        f"sent Origin: {security.CORS_ORIGIN}; got Access-Control-Allow-Origin: {security.CORS_ORIGIN}, "
        "Access-Control-Allow-Credentials: true"
    )


def test_live_web_evidence_names_the_request(tls_server, tls_cert):
    cfg = Config(audit=True, ca_bundle=str(tls_cert / "c.pem"), **QUIET)
    got = by_id(api.diagnose(f"https://localhost:{tls_server}/ok", cfg).audit)
    assert got["hsts"].evidence == f"GET https://localhost:{tls_server}/ok -> 200; no Strict-Transport-Security header"
    assert got["security-txt"].evidence == "GET /.well-known/security.txt -> HTTP 404"
    assert f"localhost:{tls_server}" in got["old-tls"].evidence


def test_a_redirect_target_is_shown_without_its_query(monkeypatch):
    answer = (302, [("Location", "http://x.test/login?token=SECRETVALUE#frag")])
    monkeypatch.setattr(security, "_get", lambda *a: answer)
    from netdoctor.target import parse_target

    item = security._redirect_item(parse_target("http://x.test/"), Config())
    assert item.evidence == "GET http://x.test/ -> HTTP 302, Location: http://x.test/login"


# ------------------------------------------------------------------ evidence: TLS and certificates
def test_tls_evidence_says_what_the_server_answered(tls_server):
    got = by_id(security.tls_items("127.0.0.1", tls_server, 3.0))
    where = f"127.0.0.1:{tls_server}"
    assert got["old-tls"].evidence == f"{where} did not accept a TLS 1.0 or TLS 1.1 ClientHello"
    assert got["tls1.2"].evidence == f"{where} answered a TLS 1.2 ClientHello with a ServerHello"
    assert got["weak-ciphers"].evidence.startswith(where)


def test_tls_evidence_after_starttls_says_so(tls_cert):
    with upgrading_server("smtp", tls_cert) as port:
        got = by_id(security.starttls_items("smtp", "127.0.0.1", port, 3.0))
    assert got["starttls"].evidence == f"127.0.0.1:{port} accepted the smtp request to switch to TLS"
    assert f"127.0.0.1:{port} (after smtp STARTTLS)" in got["old-tls"].evidence
    assert "RFC 3207" in got["starttls"].references


def test_certificate_evidence_carries_the_fingerprint():
    import hashlib

    der = make_cert()
    fingerprint = hashlib.sha256(der).hexdigest()
    for item in security.cert_items([der], __import__("datetime").datetime.now(__import__("datetime").timezone.utc)):
        assert fingerprint in item.evidence.replace(":", "").lower(), item.id


# ------------------------------------------------------------------ evidence: DNS and ports
ZONE = {
    ("example.test", 16): [txt("v=spf1 +all")],
    ("example.test", 15): [b"\x00\x0a" + _name("mail.example.test")],
}


def test_dns_evidence_shows_the_record_or_that_there_is_none():
    with dns_server(ZONE) as port:
        got = by_id(security.dns_items("example.test", ["127.0.0.1"], 2, port))
    assert got["spf"].evidence == "TXT example.test: v=spf1 +all"
    assert got["dmarc"].evidence == "no v=DMARC1 TXT record at _dmarc.example.test"
    assert got["caa"].evidence == "no CAA record at example.test"


def test_port_evidence_names_the_connection():
    (item,) = security.port_items([PortResult(23, "open", "telnet")], "192.0.2.7")
    assert item.evidence == "TCP connection to 192.0.2.7:23 succeeded"
    assert "NIST SP 800-41r1" in item.references


# ------------------------------------------------------------------ DMARC test mode (RFC 9989)
@pytest.mark.parametrize(
    "record,grade,words",
    [
        ("v=DMARC1; p=reject", "pass", "enforced"),
        ("v=DMARC1; p=reject; t=y", "pass", "applied as quarantine"),
        ("v=DMARC1; p=quarantine; t=y", "warn", "test mode"),
        ("v=DMARC1; p=quarantine; t=n", "pass", "enforced"),
        ("v=DMARC1; p=none; t=y", "warn", "only monitors"),
    ],
)
def test_dmarc_test_mode_lowers_the_policy_by_one_level(record, grade, words):
    zone = {("_dmarc.example.test", 16): [txt(record)]}
    with dns_server(zone) as port:
        got = by_id(security.dns_items("example.test", ["127.0.0.1"], 2, port))["dmarc"]
    assert (got.grade, words in got.title) == (grade, True), got.title


# ------------------------------------------------------------------ the reports
def session():
    items = [
        AuditItem("hsts", "http", "fail", "HSTS is not enabled", "", "Send HSTS", "no such header"),
        AuditItem("nosniff", "http", "pass", "MIME sniffing disabled", "", "", "X-Content-Type-Options: nosniff"),
    ]
    return SessionReport("1.5.0", "now", [TargetReport("x.test", "x.test", audit=items)])


def test_text_report_shows_proof_and_standard_for_problems_only():
    text = report.render_text(session(), color=False, ascii_only=True)
    assert "evidence: no such header" in text and "standard: RFC 6797" in text
    assert "evidence: X-Content-Type-Options" not in text


def test_the_simple_answer_stays_simple():
    text = report.explain_report(session().reports[0])
    assert "evidence:" not in text and "RFC" not in text


@pytest.mark.parametrize("render", [report.render_markdown, render_html])
def test_other_reports_show_them_too(render):
    out = render(session())
    assert "no such header" in out and "RFC 6797" in out


def test_json_carries_both_for_every_item():
    data = json.loads(report.render_json(session()))
    hsts, nosniff = data["reports"][0]["audit"]
    assert hsts["evidence"] == "no such header" and "RFC 6797" in hsts["references"]
    assert nosniff["evidence"] == "X-Content-Type-Options: nosniff" and nosniff["references"]


def test_sarif_links_the_rule_to_its_standard():
    run = json.loads(render_sarif(session()))["runs"][0]
    (rule,) = run["tool"]["driver"]["rules"]
    assert rule["helpUri"] == "https://www.rfc-editor.org/rfc/rfc6797"
    assert "RFC 6797" in rule["help"]["text"]
    (result,) = run["results"]
    assert result["properties"]["evidence"] == "no such header"
    assert "RFC 6797" in result["properties"]["references"]
