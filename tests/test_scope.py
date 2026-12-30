"""A scope file: only hosts that were listed are ever contacted, and there is a record of what was."""

from __future__ import annotations

import http.server
import json
import socket
import threading

import pytest

from netdoctor import api, cli, netguard
from netdoctor.config import Config
from netdoctor.scope import Scope, ScopeError

FAST = ["--no-icmp", "--timeout", "6", "--samples", "1"]
QUIET = {"icmp": False, "samples": 1, "timeout": 6.0}


def scope(text, tmp_path):
    path = tmp_path / "scope.txt"
    path.write_text(text, "utf-8")
    return Scope.load(str(path))


@pytest.fixture
def tried(monkeypatch):
    """Every address anything tried to connect to."""
    seen: list[str] = []
    connect = socket.socket.connect

    def spy(sock, address):
        if sock.type == socket.SOCK_STREAM:
            seen.append(address[0])
        return connect(sock, address)

    monkeypatch.setattr(socket.socket, "connect", spy)
    return seen


# ------------------------------------------------------------------ what the file means
def test_names_wildcards_addresses_and_exclusions(tmp_path):
    s = scope(
        "# client A\nexample.test\n*.shop.test   # not shop.test itself\n10.0.0.0/8\n192.0.2.7\n2001:db8::/32\n"
        "!prod.shop.test\n!10.9.0.0/16\n",
        tmp_path,
    )
    assert s.allows("example.test", "203.0.113.5") and s.allows("EXAMPLE.test.", "203.0.113.5")
    assert not s.allows("www.example.test", "203.0.113.5")
    assert s.allows("a.b.shop.test", "203.0.113.5")
    assert not s.allows("shop.test", "203.0.113.5")
    assert not s.allows("evilshop.test", "203.0.113.5")
    assert s.allows("10.1.2.3", "10.1.2.3") and s.allows("anything.test", "10.1.2.3")
    assert s.allows("192.0.2.7", "192.0.2.7") and not s.allows("192.0.2.8", "192.0.2.8")
    assert s.allows("2001:db8::1", "2001:db8::1%eth0")
    assert not s.allows("prod.shop.test", "203.0.113.5")  # excluded name beats the wildcard
    assert not s.allows("a.shop.test", "10.9.1.1")  # excluded address beats an allowed name
    assert not s.allows("10.9.1.1", "::ffff:10.9.1.1")  # in any disguise
    assert not s.allows("example.test", "64:ff9b::a09:101")


@pytest.mark.parametrize(
    "bad",
    ["", "# only a comment\n", "!10.0.0.1\n", "https://example.test\n", "example.test:443\n", "10.0.0.5/8\n",
     "10.0.0\n", "a b\n", "*example.test\n", "*.\n", "!\n"],
)  # fmt: skip
def test_a_scope_that_could_be_misread_is_refused(tmp_path, bad):
    with pytest.raises(ScopeError):
        scope(bad, tmp_path)


def test_a_missing_scope_file_is_an_error(tmp_path):
    with pytest.raises(ScopeError):
        Scope.load(str(tmp_path / "nope"))


# ------------------------------------------------------------------ enforcement
@pytest.mark.parametrize("target", ["127.0.0.1:{p}", "localhost:{p}", "ssh://127.0.0.1:{p}"])
def test_an_unlisted_target_is_never_contacted(tmp_path, http_server, tried, target):
    cfg = Config(scope=scope("192.0.2.0/24\n", tmp_path), audit=True, ports=(http_server,), **QUIET)
    with pytest.raises(netguard.OutOfScopeError):
        api.diagnose(target.format(p=http_server), cfg)
    assert tried == []


def test_an_excluded_address_is_refused_even_under_a_listed_name(tmp_path, http_server, tried):
    cfg = Config(scope=scope("localhost\n!127.0.0.1\n", tmp_path), **QUIET)
    with pytest.raises(netguard.OutOfScopeError):
        api.diagnose(f"localhost:{http_server}", cfg)
    assert tried == []


def test_one_unlisted_target_stops_the_whole_batch_before_it_starts(tmp_path, http_server, tried, capsys):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n", "utf-8")
    code = cli.main([f"http://127.0.0.1:{http_server}/ok", "192.0.2.9", "--scope", str(path), *FAST])
    assert code == 2
    assert "192.0.2.9" in capsys.readouterr().err
    assert tried == []


def test_a_listed_target_is_checked_fully_and_nobody_else_is_contacted(tmp_path, http_server, tried):
    cfg = Config(scope=scope("127.0.0.1\n", tmp_path), audit=True, **QUIET)
    report = api.diagnose(f"http://127.0.0.1:{http_server}/ok", cfg)
    assert report.http is not None and report.http.ok and report.audit
    assert set(tried) == {"127.0.0.1"}


def test_a_scope_switches_off_third_party_contact(tmp_path):
    cfg = Config(
        scope=scope("example.test\n", tmp_path), dns_compare=True, doh_servers=("https://dns.google/dns-query",)
    )
    assert (cfg.third_party, cfg.dns_compare, cfg.reference, cfg.doh_servers) == (False, False, (), ())


def test_the_quiet_switch_on_its_own():
    cfg = Config(third_party=False)
    assert (cfg.dns_compare, cfg.reference, cfg.doh_servers) == (False, (), ())


def test_a_redirect_out_of_scope_is_not_followed(tmp_path, tried):
    class Redirect(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "http://127.0.0.2:9/elsewhere")
            self.send_header("Content-Length", "0")
            self.end_headers()

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        cfg = Config(scope=scope("127.0.0.1\n", tmp_path), audit=True, **QUIET)
        report = api.diagnose(f"http://127.0.0.1:{srv.server_address[1]}/", cfg)
    finally:
        srv.shutdown()
        srv.server_close()
    assert "127.0.0.2" not in tried
    assert "REDIRECT_OUT_OF_SCOPE" in [f.code for f in report.findings]
    assert report.verdict is not None and "scope" in report.verdict.evidence[0]


def test_port_scan_stays_inside_the_scope(tmp_path, closed_port, tried):
    with pytest.raises(netguard.OutOfScopeError):
        api.scan_ports("127.0.0.1", [closed_port], 1.0, scope=scope("192.0.2.1\n", tmp_path))
    assert tried == []
    got = api.scan_ports("127.0.0.1", [closed_port], 6.0, scope=scope("127.0.0.1\n", tmp_path))
    assert [p.state for p in got] == ["closed"]


@pytest.mark.parametrize("flag", [["--no-third-party"], ["--scope", "SCOPE"]])
def test_the_internet_check_needs_third_parties(tmp_path, flag, tried, capsys):
    path = tmp_path / "scope.txt"
    path.write_text("127.0.0.1\n", "utf-8")
    assert cli.main(["--check-internet", *[str(path) if f == "SCOPE" else f for f in flag]]) == 2
    assert tried == []


# ------------------------------------------------------------------ the record
def test_the_activity_log_records_what_was_contacted(tmp_path, http_server):
    log = tmp_path / "activity.jsonl"
    url = f"http://127.0.0.1:{http_server}/ok"
    cli.main([url, "--no-third-party", "--activity-log", str(log), *FAST])
    cli.main([url, "--no-third-party", "--activity-log", str(log), *FAST])  # it appends
    rows = [json.loads(line) for line in log.read_text("utf-8").splitlines()]
    assert [r["action"] for r in rows].count("start") == 2
    assert [r["action"] for r in rows].count("end") == 2
    assert rows[0]["targets"] == [url]
    contacted = {(r["protocol"], r["address"], r["port"]) for r in rows if r["action"] == "connect"}
    assert contacted == {("tcp", "127.0.0.1", http_server)}  # and no route probe or third party
    assert all(r["time"].endswith("Z") for r in rows)


def test_nothing_is_recorded_after_the_run_ends(tmp_path, http_server):
    log = tmp_path / "activity.jsonl"
    cli.main([f"http://127.0.0.1:{http_server}/ok", "--no-third-party", "--activity-log", str(log), *FAST])
    size = log.stat().st_size
    with socket.create_connection(("127.0.0.1", http_server), timeout=3):
        pass
    assert log.stat().st_size == size


def test_a_log_that_cannot_be_written_stops_before_any_traffic(tmp_path, http_server, tried):
    missing = tmp_path / "no" / "such" / "dir" / "a.jsonl"
    assert cli.main([f"127.0.0.1:{http_server}", "--activity-log", str(missing), *FAST]) == 2
    assert tried == []
