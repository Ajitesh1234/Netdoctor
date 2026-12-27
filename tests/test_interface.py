"""The command line for everyday users and the Python API for developers."""

from __future__ import annotations

import asyncio
import json

import pytest

import netdoctor
from netdoctor import cli, local
from netdoctor.models import ConnectionReport, Culprit, Verdict

FAST = ["--no-icmp", "--no-reference", "--no-dns-compare", "--samples", "2", "--timeout", "2"]
CONNECTED = ConnectionReport(
    [], Verdict(Culprit.NONE, "high", "Your internet connection is working.", "Nothing to do.")
)


def run(capsys, *args):
    code = cli.main(list(args))
    return code, capsys.readouterr().out


def test_simple_mode_for_a_working_site(capsys, http_server):
    code, out = run(capsys, f"http://127.0.0.1:{http_server}/ok", "--simple", *FAST)
    assert code == 0 and "Working" in out and "TCP" not in out and len(out.splitlines()) <= 4


def test_simple_mode_says_who_and_what_to_do(capsys, closed_port):
    code, out = run(capsys, f"http://127.0.0.1:{closed_port}/", "--simple", *FAST)
    assert code == 3
    assert "Not working" in out and "Whose problem" in out and "What to do" in out
    assert "TCP_UNREACHABLE" not in out


def test_full_report_includes_the_verdict(capsys, closed_port):
    _, out = run(capsys, f"http://127.0.0.1:{closed_port}/", *FAST)
    assert "Verdict:" in out


def test_json_carries_verdict_audit_and_ports(capsys, tls_server, tls_cert):
    _, out = run(capsys, f"https://127.0.0.1:{tls_server}/ok", "--json", "--audit", "--ports", str(tls_server),
                 "--ca-bundle", str(tls_cert / "c.pem"), *FAST)  # fmt: skip
    rep = json.loads(out)["reports"][0]
    assert rep["verdict"]["culprit"] == "none" and rep["audit"] and rep["ports"][0]["state"] == "open"


@pytest.mark.parametrize("fmt", ["text", "markdown", "html"])
def test_every_format_shows_the_audit_and_ports(capsys, tls_server, tls_cert, fmt):
    _, out = run(capsys, f"https://127.0.0.1:{tls_server}/ok", "-f", fmt, "--audit", "--ports", str(tls_server),
                 "--ca-bundle", str(tls_cert / "c.pem"), *FAST)  # fmt: skip
    assert "Security audit" in out and "HSTS" in out and "Ports" in out


def test_bad_port_list_is_a_usage_error(capsys):
    assert cli.main(["example.com", "--ports", "99999"]) == 2


def test_list_protocols(capsys):
    code, out = run(capsys, "--list-protocols")
    assert code == 0 and all(x in out for x in ("ssh://", "smtp://", "ntp://", "quic://", "postgres://"))


def test_check_internet_flag(capsys, monkeypatch):
    monkeypatch.setattr(local, "check_internet", lambda cfg: CONNECTED)
    code, out = run(capsys, "--check-internet")
    assert code == 0 and "working" in out


class _Terminal:
    def __init__(self, answer):
        self.answer = answer

    def isatty(self):
        return True

    def readline(self):
        return self.answer + "\n"


def test_running_with_no_arguments_asks_and_checks_the_internet(capsys, monkeypatch):
    monkeypatch.setattr(local, "check_internet", lambda cfg: CONNECTED)
    monkeypatch.setattr(cli.sys, "stdin", _Terminal(""))
    code, out = run(capsys)
    assert code == 0 and "working" in out


def test_running_with_no_arguments_can_check_a_site(capsys, monkeypatch, http_server):
    monkeypatch.setattr(cli.sys, "stdin", _Terminal(f"http://127.0.0.1:{http_server}/ok"))
    code, out = run(capsys)
    assert code == 0 and "Working" in out


def test_config_file_accepts_the_new_settings(tmp_path, capsys):
    path = tmp_path / "n.toml"
    path.write_text('targets = ["x.test"]\n[checks]\naudit = true\nports = "22,80"\nreference = false\n')
    code, out = run(capsys, "--config", str(path), "--print-config")
    shown = json.loads(out)
    assert code == 0 and shown["audit"] is True and shown["ports"] == "22,80" and shown["reference"] is False


# ------------------------------------------------------------------ Python API
OPTIONS = {"icmp": False, "reference": (), "dns_compare": False, "samples": 2, "timeout": 2.0}


def test_diagnose_takes_keyword_options(http_server):
    rep = netdoctor.diagnose(f"http://127.0.0.1:{http_server}/ok", ports=str(http_server), **OPTIONS)
    assert rep.ok and rep.verdict.culprit is netdoctor.Culprit.NONE and rep.ports[0].state == "open"
    assert rep.explain().startswith("http://127.0.0.1")


def test_async_and_audit_and_scan(http_server, closed_port):
    url = f"http://127.0.0.1:{http_server}/ok"
    assert asyncio.run(netdoctor.diagnose_async(url, **OPTIONS)).ok
    assert netdoctor.audit(url, **OPTIONS).audit
    states = [p.state for p in netdoctor.scan_ports("127.0.0.1", f"{http_server},{closed_port}", timeout=1)]
    assert sorted(states) == ["closed", "open"]
    assert "ssh" in [p.name for p in netdoctor.list_protocols()]


def test_package_ships_type_information():
    from pathlib import Path

    assert (Path(netdoctor.__file__).parent / "py.typed").exists()
