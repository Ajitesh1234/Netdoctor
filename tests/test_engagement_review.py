"""Ways round the scope file and the quiet switch, and other faults found by an independent review."""

from __future__ import annotations

import contextlib
import http.server
import json
import socket
import struct
import threading
import time

import pytest

from netdoctor import api, cli, mcp_server, netguard, records, runner, security, tlsprobe
from netdoctor.config import Config
from netdoctor.models import DnsResult, HttpHop, HttpResult, ServiceResult, Status, TargetReport
from netdoctor.scope import Scope, ScopeError
from netdoctor.settings import Settings
from netdoctor.target import parse_target
from test_audit import dns_server

FAST = ["--no-icmp", "--timeout", "3", "--samples", "1"]
QUIET = {"icmp": False, "samples": 1, "timeout": 3.0}


def scope(text, tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text(text, "utf-8")
    return Scope.load(str(path))


@contextlib.contextmanager
def web(location=None):
    """A server that records requests and, if asked, redirects every GET."""
    seen: list[str] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(f"{self.command} {self.path}")
            self.send_response(302 if location else 200)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_POST = do_GET  # noqa: N815

        def log_message(self, *args):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_address[1], seen
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def looked_up(monkeypatch):
    """Every name anything asked the system to resolve."""
    seen: list[str] = []
    real = socket.getaddrinfo

    def spy(host, *args, **kwargs):
        seen.append(host)
        return real(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", spy)
    return seen


# ------------------------------------------------------------------ webhooks
def watch_args(port, *extra):
    return ["--watch", "--max-runs", "1", "--notify-on", "initial", "--webhook", f"http://127.0.0.1:{port}/hook",
            "--webhook-allow-private", "--webhook-allow-http", *FAST, *extra]  # fmt: skip


def test_a_webhook_is_a_third_party_and_is_refused_when_those_are_off(capsys):
    with web() as (hook, received), web() as (site, _):
        code = cli.main([f"http://127.0.0.1:{site}/", "--no-third-party", *watch_args(hook)])
    assert code == 2 and received == []
    assert "--webhook" in capsys.readouterr().err


def test_a_webhook_outside_the_scope_gets_nothing(tmp_path, capsys):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n!127.0.0.9\n", "utf-8")
    with web() as (site, _):
        code = cli.main(
            [f"http://127.0.0.1:{site}/", "--scope", str(path), "--watch", "--max-runs", "1", "--notify-on", "initial",
             "--webhook", "http://192.0.2.5/hook", "--webhook-allow-private", "--webhook-allow-http", *FAST]
        )  # fmt: skip
    assert code == 2 and "192.0.2.5" in capsys.readouterr().err


def test_a_webhook_inside_the_scope_still_works(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n", "utf-8")
    with web() as (hook, received), web() as (site, _):
        cli.main([f"http://127.0.0.1:{site}/", "--scope", str(path), *watch_args(hook)])
    assert received == ["POST /hook"]


# ------------------------------------------------------------------ redirects
def test_quiet_mode_does_not_follow_a_redirect_to_another_host(looked_up):
    with web() as (other, received), web(f"http://localhost:{other}/elsewhere") as (port, _):
        report = api.diagnose(f"http://127.0.0.1:{port}/", Config(third_party=False, audit=True, **QUIET))
    assert received == [] and "localhost" not in looked_up
    codes = {f.code for f in report.findings}
    assert "REDIRECT_NOT_FOLLOWED" in codes and report.status is Status.DEGRADED, codes


def test_a_server_cannot_make_a_scoped_run_look_up_a_name_of_its_choosing(tmp_path, looked_up):
    with web("http://token-123.attacker.invalid/") as (port, _):
        report = api.diagnose(f"http://127.0.0.1:{port}/", Config(scope=scope("127.0.0.0/8\n", tmp_path), **QUIET))
    assert "token-123.attacker.invalid" not in looked_up
    assert "REDIRECT_OUT_OF_SCOPE" in {f.code for f in report.findings}


def test_an_unlisted_target_is_not_even_looked_up_when_the_scope_lists_only_names(tmp_path, looked_up):
    with pytest.raises(netguard.OutOfScopeError):
        api.diagnose("unlisted.invalid", Config(scope=scope("listed.invalid\n", tmp_path), **QUIET))
    assert "unlisted.invalid" not in looked_up


def test_the_connection_check_is_refused_under_a_scope(tmp_path, looked_up):
    with pytest.raises(ValueError, match="scope"):
        api.check_internet(scope=scope("127.0.0.1\n", tmp_path))
    assert looked_up == []


# ------------------------------------------------------------------ empty and mistyped input
@pytest.mark.parametrize("flag", ["--scope", "--activity-log", "-iL"])
def test_an_empty_file_name_is_an_error_not_silently_ignored(flag, capsys):
    assert cli.main(["127.0.0.1:9", flag, "", *FAST]) == 2
    assert capsys.readouterr().err


def test_the_agent_server_refuses_an_empty_scope():
    with pytest.raises(SystemExit) as stopped:
        mcp_server.main(["--scope", ""])
    assert stopped.value.code == 2


@pytest.mark.parametrize("entry", ["!10.0.0.5-10", "!10.0.0.1-254", "!10.0.0.x", "!10.0.0.5_old", "10.x"])
def test_a_mistyped_address_range_is_not_taken_for_a_host_name(tmp_path, entry):
    with pytest.raises(ScopeError):
        scope(f"10.0.0.0/24\n{entry}\n", tmp_path)


def test_names_that_start_with_numbers_are_still_names(tmp_path):
    assert scope("10.0.0.5.nip.io\n123.example.com\n", tmp_path).names("10.0.0.5.nip.io")


def test_the_scope_file_is_read_once(tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n", "utf-8")
    settings = Settings(scope_file=str(path))
    first = settings.to_config()
    path.unlink()  # a pipe such as <(...) can only be read once
    assert settings.to_config().scope is first.scope
    json.dumps(settings.redacted())


# ------------------------------------------------------------------ secrets
def test_tokens_in_headers_and_paths_stay_out_of_the_evidence():
    items = security.header_items(
        [
            ("Content-Security-Policy", "default-src 'self'; report-uri https://x.test/r?token=SECRET1"),
            ("Referrer-Policy", "no-referrer"),
            ("Server", "web/1.2 (;jsessionid=SECRET2)"),
        ]
    )
    text = json.dumps([(i.evidence, i.detail) for i in items])
    assert "SECRET1" not in text and "SECRET2" not in text and "report-uri https://x.test/r?" in text


def test_a_session_id_in_the_path_stays_out_of_the_evidence(monkeypatch):
    monkeypatch.setattr(security, "_get", lambda *a: (200, []))
    monkeypatch.setattr(security, "_probe_items", lambda *a: [])
    url = "https://x.test/ok;jsessionid=SECRET3?t=SECRET4"
    result = HttpResult(ok=True, scheme="https", final_url=url, hops=[HttpHop(url, 200, "OK", 1.0, 1.0)])
    items = security._page_items(parse_target(url), result, Config())
    assert items and all(i.evidence.startswith("GET https://x.test:443/ok -> 200; ") for i in items)


def test_the_activity_log_does_not_keep_secrets_from_targets(tmp_path):
    log = tmp_path / "activity.log"
    with web() as (port, _):
        cli.main([f"http://user:SECRET5@127.0.0.1:{port}/p?token=SECRET6", "--activity-log", str(log), *FAST])
        cli.main([f"http://127.0.0.1:{port}/p;sid=SECRET7#SECRET8", "--activity-log", str(log), *FAST])
    text = log.read_text("utf-8")
    assert "SECRET" not in text and f"127.0.0.1:{port}" in text


def test_a_redirect_to_another_host_without_a_scheme_still_shows_the_host():
    assert security._without_query("//other.test/x?a=1") == "//other.test/x"


def test_the_activity_log_names_what_was_asked_of_a_resolver(tmp_path):
    from netdoctor import activity

    log = tmp_path / "activity.log"
    activity.start(str(log))
    try:
        with dns_server({}) as port:
            records.query("127.0.0.1", "example.test", records.CAA, 2, port)
    finally:
        activity.stop()
    notes = [json.loads(line) for line in log.read_text("utf-8").splitlines()]
    assert {"action": "query", "name": "example.test", "server": "127.0.0.1", "type": records.CAA} in [
        {k: v for k, v in n.items() if k != "time"} for n in notes
    ]


# ------------------------------------------------------------------ a batch keeps its results
def test_a_name_that_moves_out_of_scope_does_not_lose_the_other_results(tmp_path, monkeypatch):
    calls = {"moving.test": 0}

    def resolve(host, timeout):
        if host != "moving.test":
            return [host]
        calls[host] += 1
        return ["127.0.0.1"] if calls[host] == 1 else ["192.0.2.1"]

    monkeypatch.setattr(runner, "_resolve", resolve)
    cfg = Config(scope=scope("127.0.0.1\n", tmp_path), **QUIET)
    with web() as (port, _):
        session = runner.run([f"http://127.0.0.1:{port}/", "moving.test"], cfg)
    first, second = session.reports
    assert first.status is Status.HEALTHY
    assert [f.code for f in second.findings] == ["ADDRESS_OUT_OF_SCOPE"] and second.status is Status.DEGRADED
    assert second.audit[0].id.startswith("error-")  # so that --fail-on cannot pass an untested target
    assert second.verdict is not None


def test_watch_keeps_reporting_the_other_targets_when_one_moves_out_of_scope(tmp_path, monkeypatch, capsys):
    calls = {"n": 0}

    def resolve(host, timeout):
        if host != "moving.test":
            return [host]
        calls["n"] += 1
        return ["127.0.0.1"] if calls["n"] == 1 else ["192.0.2.1"]

    monkeypatch.setattr(runner, "_resolve", resolve)
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n", "utf-8")
    with web() as (port, _):
        cli.main(
            [f"http://127.0.0.1:{port}/", "moving.test", "--scope", str(path), "--json", "--watch",
             "--max-runs", "1", *FAST]
        )  # fmt: skip
    events = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    seen = {e["report"]["target"]: e["status"] for e in events if e["event"] == "initial"}
    assert seen == {f"http://127.0.0.1:{port}/": "healthy", "moving.test": "degraded"}


# ------------------------------------------------------------------ honest "could not test"
def server_hello(version=0x0303, cipher=0xC02F):
    body = struct.pack("!H", version) + bytes(32) + b"\x00" + struct.pack("!H", cipher) + b"\x00"
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, 0x0303, len(message)) + message


@contextlib.contextmanager
def raw_server(reply, delay=0.0):
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(32)

    def serve():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = listener.accept()

                def talk(conn=conn):
                    with contextlib.suppress(OSError), conn:
                        conn.settimeout(5)
                        conn.recv(4096)
                        time.sleep(delay)
                        conn.sendall(reply)
                        time.sleep(0.2)

                threading.Thread(target=talk, daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    try:
        yield listener.getsockname()[1]
    finally:
        listener.close()


def test_a_broken_server_hello_earns_no_passes():
    empty = struct.pack("!BHH", 22, 0x0303, 4) + b"\x02\x00\x00\x00"
    with raw_server(empty) as port:
        items = security.tls_items("127.0.0.1", port, 2.0)
    assert {i.grade for i in items} == {"unknown"}, [(i.id, i.grade) for i in items]


def test_a_slow_opening_exchange_does_not_eat_the_handshake_time():
    with raw_server(server_hello(), delay=0.6) as port:
        reply = tlsprobe.hello(
            "127.0.0.1", port, 1.0, netguard.UNLIMITED, tlsprobe.TLS12, (0xC02F,), upgrade=lambda s: time.sleep(0.6)
        )
    assert reply.kind == "hello"


def test_a_server_that_stops_offering_the_switch_is_reported_as_such(monkeypatch):
    def upgrade(sock):
        raise OSError("421 too many connections")

    with raw_server(server_hello()) as port:
        survey = tlsprobe.survey("127.0.0.1", port, 2.0, upgrade=upgrade)
        assert not survey.reachable and survey.note.startswith("The switch to TLS failed")
        monkeypatch.setattr(security.starttls, "upgrade", lambda *a: None)
        monkeypatch.setattr(security.tlsprobe, "survey", lambda *a, **k: survey)
        items = security.tls_items("127.0.0.1", port, 2.0, starttls_protocol="smtp")
    assert any("switch to TLS failed" in i.detail for i in items)


def test_a_mail_server_that_only_speaks_old_tls_is_still_audited(monkeypatch):
    asked = []
    monkeypatch.setattr(security, "tls_items", lambda host, port, *a: asked.append((host, port)) or [])
    rep = TargetReport("imaps://old.test", "old.test", dns=DnsResult(True, ["192.0.2.1"]))
    rep.service = ServiceResult("imaps", False, "192.0.2.1", 993, error="no protocols", error_kind="tls_error")
    security.run_audit(parse_target("imaps://old.test"), rep, Config(dns_compare=False))
    assert asked == [("old.test", 993)]


def test_mail_policies_say_they_were_not_tested_when_third_parties_are_off():
    rep = TargetReport("example.test", "example.test", dns=DnsResult(True, ["192.0.2.1"]))
    items = security.run_audit(parse_target("example.test"), rep, Config(third_party=False))
    got = {i.id: i.grade for i in items}
    assert got.get("mta-sts") == "unknown" and got.get("tls-rpt") == "unknown", got
