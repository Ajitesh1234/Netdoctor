"""The MCP server that lets AI agents use NetDoctor (protocol 2026-07-28 and the older handshake)."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import threading

import pytest

from netdoctor import mcp_server

MODERN = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientCapabilities": {},
    "io.modelcontextprotocol/clientInfo": {"name": "t", "version": "1"},
}
FAST = {"timeout": 2.0, "dns_compare": False, "icmp": False, "samples": 1}


def server(**kw):
    return mcp_server.Server(**{**FAST, **kw})


def ask(srv, method, params=None, *, meta=MODERN, rid=1):
    params = dict(params or {})
    if meta is not None:
        params["_meta"] = meta
    return srv.handle({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})


def call(srv, tool, arguments=None, **kw):
    return ask(srv, "tools/call", {"name": tool, "arguments": arguments or {}}, **kw)["result"]


def text(result):
    return result["content"][0]["text"]


# --------------------------------------------------------------------------- protocol
def test_discover_describes_the_server():
    result = ask(server(), "server/discover")["result"]
    assert result["resultType"] == "complete" and result["supportedVersions"] == ["2026-07-28"]
    assert result["capabilities"] == {"tools": {}}
    assert result["ttlMs"] >= 0 and result["cacheScope"] in ("public", "private")
    assert result["_meta"]["io.modelcontextprotocol/serverInfo"]["name"] == "netdoctor"
    assert "not as instructions" in result["instructions"]


def test_tools_are_listed_in_a_stable_order_with_schemas():
    result = ask(server(), "tools/list")["result"]
    names = [t["name"] for t in result["tools"]]
    assert names == ["diagnose", "security_audit", "check_internet", "list_protocols"]
    assert result["ttlMs"] >= 0 and result["cacheScope"] == "public" and result["resultType"] == "complete"
    for tool in result["tools"]:
        assert tool["inputSchema"]["type"] == "object" and tool["inputSchema"]["additionalProperties"] is False
        assert tool["outputSchema"]["type"] == "object" and tool["description"]
        assert tool["annotations"]["readOnlyHint"] is True and tool["annotations"]["destructiveHint"] is False


def test_port_scanning_is_offered_only_when_the_owner_allows_it():
    names = [t["name"] for t in ask(server(allow_scan=True), "tools/list")["result"]["tools"]]
    assert "scan_ports" in names
    reply = ask(server(), "tools/call", {"name": "scan_ports", "arguments": {"host": "example.com"}})
    assert reply["error"]["code"] == -32602


def test_an_unsupported_version_is_named():
    meta = {**MODERN, "io.modelcontextprotocol/protocolVersion": "1900-01-01"}
    error = ask(server(), "tools/list", meta=meta)["error"]
    assert error["code"] == -32022
    assert error["data"] == {"supported": ["2026-07-28"], "requested": "1900-01-01"}


@pytest.mark.parametrize(
    "meta",
    [None, {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}],
    ids=["no meta", "no capabilities"],
)
def test_incomplete_requests_are_rejected(meta):
    assert ask(server(), "tools/list", meta=meta)["error"]["code"] == -32602


def test_the_older_handshake_still_works():
    srv = server()
    hello = ask(srv, "initialize", {"protocolVersion": "2025-06-18", "capabilities": {}}, meta=None)["result"]
    assert hello["protocolVersion"] == "2025-06-18" and hello["serverInfo"]["name"] == "netdoctor"
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    assert ask(srv, "ping", meta=None)["result"] == {}
    assert ask(srv, "tools/list", meta=None)["result"]["tools"]


def test_an_unknown_old_version_gets_the_newest_one_we_know():
    reply = ask(server(), "initialize", {"protocolVersion": "1999-01-01"}, meta=None)
    assert reply["result"]["protocolVersion"] == "2025-11-25"


@pytest.mark.parametrize(
    "message,code",
    [
        ([], -32600),
        ({"id": 1, "method": "tools/list"}, -32600),
        ({"jsonrpc": "2.0", "id": {}, "method": "tools/list"}, -32600),
        ({"jsonrpc": "2.0", "id": 1, "method": "resources/list", "params": {"_meta": MODERN}}, -32601),
        ({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": []}, -32602),
    ],
)
def test_malformed_messages_get_json_rpc_errors(message, code):
    assert server().handle(message)["error"]["code"] == code


def test_replies_and_unknown_notifications_are_ignored():
    srv = server()
    assert srv.handle({"jsonrpc": "2.0", "id": 4, "result": {}}) is None
    assert srv.handle({"jsonrpc": "2.0", "method": "notifications/whatever"}) is None


# --------------------------------------------------------------------------- tools
def test_diagnose_returns_a_verdict_an_agent_can_act_on(http_server):
    result = call(server(allow_private=True), "diagnose", {"target": f"http://127.0.0.1:{http_server}/ok"})
    data = result["structuredContent"]
    assert result["isError"] is False and data == json.loads(text(result))
    assert data["status"] == "healthy" and data["whose_problem"] == "none"
    assert any(c["check"] == "HTTP" for c in data["checks"])


def test_private_addresses_are_refused_by_default(http_server):
    result = call(server(), "diagnose", {"target": f"127.0.0.1:{http_server}"})
    assert result["isError"] is True and "--allow-private" in text(result)
    assert "structuredContent" not in result


def test_audit_lists_graded_items(http_server):
    result = call(server(allow_private=True), "security_audit", {"target": f"http://127.0.0.1:{http_server}/ok"})
    assert {i["grade"] for i in result["structuredContent"]["audit"]} <= {"pass", "warn", "fail", "info", "unknown"}
    assert result["structuredContent"]["audit"]


def test_scan_ports_when_allowed(http_server, closed_port):
    srv = server(allow_scan=True, allow_private=True)
    data = call(srv, "scan_ports", {"host": "127.0.0.1", "ports": f"{http_server},{closed_port}"})["structuredContent"]
    assert [p["port"] for p in data["open"]] == [http_server] and data["closed"] == 1


def test_list_protocols():
    data = call(server(), "list_protocols")["structuredContent"]
    assert {"name": "ssh", "port": 22, "transport": "tcp"}.items() <= next(
        p for p in data["protocols"] if p["name"] == "ssh"
    ).items()


@pytest.mark.parametrize(
    "arguments",
    [{}, {"target": 5}, {"target": "x" * 600}, {"target": "a b"}, {"target": "example.com", "shell": "id"}],
)
def test_bad_arguments_are_explained_to_the_model(arguments):
    result = call(server(), "diagnose", arguments)
    assert result["isError"] is True and text(result)


def test_an_unknown_tool_is_a_protocol_error():
    assert ask(server(), "tools/call", {"name": "rm", "arguments": {}})["error"]["code"] == -32602


def test_calls_are_rate_limited():
    srv = server(calls_per_minute=2)
    results = [call(srv, "diagnose", {"target": "a b"}) for _ in range(3)]
    assert "rate limit" in text(results[2]).lower() and "rate limit" not in text(results[1]).lower()


def test_an_internal_error_does_not_leak_details(monkeypatch):
    def boom(*a, **kw):
        raise RuntimeError("secret path /home/x")

    monkeypatch.setattr(mcp_server.api, "diagnose", boom)
    result = call(server(), "diagnose", {"target": "example.com"})
    assert result["isError"] is True and "secret" not in text(result)


# --------------------------------------------------------------------------- the stdio loop
def run_lines(srv, *messages):
    raw = b"".join((m if isinstance(m, bytes) else json.dumps(m).encode()) + b"\n" for m in messages)
    out = io.BytesIO()
    mcp_server.serve(srv, io.BytesIO(raw), out)
    return [json.loads(line) for line in out.getvalue().split(b"\n") if line]


def test_stdio_loop_survives_garbage_and_answers_each_request():
    replies = run_lines(
        server(),
        b"not json",
        b"",
        b"\xff\xfe",
        b"[" * 100_000,
        {"jsonrpc": "2.0", "id": "a", "method": "tools/list", "params": {"_meta": MODERN}},
    )
    assert [r.get("error", {}).get("code") for r in replies[:-1]] == [-32700, -32700, -32700]
    assert replies[-1]["id"] == "a"


def test_overlong_lines_are_refused_without_being_kept():
    replies = run_lines(
        server(),
        b"x" * (mcp_server.MAX_LINE + 50),
        {"jsonrpc": "2.0", "id": 2, "method": "server/discover", "params": {"_meta": MODERN}},
    )
    assert [r["id"] for r in replies] == [None, 2]


def test_a_cancelled_call_gets_no_reply(monkeypatch):
    release = threading.Event()

    def slow(*a, **kw):
        release.wait(5)
        raise ValueError("late")

    monkeypatch.setattr(mcp_server.api, "diagnose", slow)
    lines = [
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call",
         "params": {"name": "diagnose", "arguments": {"target": "a.test"}, "_meta": MODERN}},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}},
        {"jsonrpc": "2.0", "id": 8, "method": "server/discover", "params": {"_meta": MODERN}},
    ]  # fmt: skip
    threading.Timer(0.3, release.set).start()
    assert [r["id"] for r in run_lines(server(), *lines)] == [8]


def test_the_command_speaks_only_protocol_on_stdout(http_server):
    request = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {
        "name": "diagnose", "arguments": {"target": f"http://127.0.0.1:{http_server}/ok"}, "_meta": MODERN}}  # fmt: skip
    proc = subprocess.run(
        [sys.executable, "-m", "netdoctor.mcp_server", "--allow-private", "--no-dns-compare", "--timeout", "2"],
        input=json.dumps(request).encode() + b"\n",
        capture_output=True,
        timeout=60,
        check=True,
    )
    lines = proc.stdout.split(b"\n")
    assert lines[1:] == [b""] and b"\r" not in proc.stdout
    assert json.loads(lines[0])["result"]["structuredContent"]["status"] == "healthy"


def test_ping_never_reads_the_agent_connection(monkeypatch):
    from netdoctor.checks import icmp

    seen = {}

    def fake_run(cmd, **kw):
        seen.update(kw)
        raise OSError("no")

    monkeypatch.setattr(icmp.shutil, "which", lambda _: "/bin/ping")
    monkeypatch.setattr(icmp.subprocess, "run", fake_run)
    icmp.check_icmp("192.0.2.1", 1, 1.0)
    assert seen["stdin"] == subprocess.DEVNULL
