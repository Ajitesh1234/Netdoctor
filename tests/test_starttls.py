"""The security audit of servers that start in plain text and then switch to TLS."""

from __future__ import annotations

import contextlib
import socket
import threading

import pytest

from conftest import server_tls_context
from netdoctor import api, security, starttls
from netdoctor.config import Config

QUIET = {"dns_compare": False, "icmp": False, "samples": 1, "reference": (), "timeout": 3.0}

# (greeting, [(what the client must send, what the server answers)])
DIALOGS = {
    "smtp": (
        b"220 mail.test ESMTP\r\n",
        [(b"EHLO", b"250-mail.test\r\n250 STARTTLS\r\n"), (b"STARTTLS", b"220 go ahead\r\n")],
    ),
    "imap": (
        b"* OK ready\r\n",
        [(b"CAPABILITY", b"* CAPABILITY IMAP4rev1 STARTTLS\r\na1 OK done\r\n"), (b"STARTTLS", b"{tag} OK begin\r\n")],
    ),
    "pop3": (b"+OK ready\r\n", [(b"CAPA", b"+OK\r\nSTLS\r\n.\r\n"), (b"STLS", b"+OK begin\r\n")]),
    "ftp": (b"220 ftp ready\r\n", [(b"SYST", b"215 UNIX\r\n"), (b"AUTH TLS", b"234 go ahead\r\n")]),
    "postgres": (b"", [(b"\x04\xd2\x16\x2f", b"S")]),
}


@contextlib.contextmanager
def upgrading_server(protocol, cert_dir, *, refuses=False, injects=b"", only_first=0):
    """A real TLS server behind the plain-text opening of ``protocol``."""
    greeting, steps = DIALOGS[protocol]
    ctx = server_tls_context(cert_dir)
    count = {"n": 0}

    def serve(conn):
        with contextlib.suppress(OSError, ValueError), conn:
            conn.settimeout(5)
            conn.sendall(greeting)
            buffer = b""
            while True:
                got = conn.recv(4096)
                if not got:
                    return
                buffer += got
                if protocol != "postgres" and not buffer.endswith(b"\n"):
                    continue
                line, buffer = buffer, b""
                upper = line.upper() if protocol != "postgres" else line
                tag = line.split()[0] if protocol == "imap" else b""
                upgrade = steps[-1]
                if upgrade[0] in upper:
                    if refuses:
                        conn.sendall(
                            {
                                "smtp": b"502 no\r\n",
                                "imap": tag + b" BAD no\r\n",
                                "pop3": b"-ERR no\r\n",
                                "ftp": b"502 no\r\n",
                                "postgres": b"N",
                            }[protocol]
                        )
                        continue
                    conn.sendall(upgrade[1].replace(b"{tag}", tag) + injects)
                    with ctx.wrap_socket(conn, server_side=True) as tls:
                        tls.recv(1024)
                    return
                for expected, answer in steps[:-1]:
                    if expected in upper:
                        if protocol == "imap":
                            answer = answer.replace(b"a1 ", tag + b" ")
                        conn.sendall(answer)
                        break
                else:
                    conn.sendall({"imap": tag + b" OK\r\n", "pop3": b"+OK\r\n"}.get(protocol, b"221 bye\r\n"))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(64)

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = sock.accept()
                count["n"] += 1
                if only_first and count["n"] > only_first:
                    conn.close()
                    continue
                threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


def audit(protocol, port, cert_dir):
    cfg = Config(ca_bundle=str(cert_dir / "c.pem"), audit=True, **QUIET)
    report = api.diagnose(f"{protocol}://127.0.0.1:{port}", cfg)
    return {item.id: item.grade for item in report.audit}


@pytest.mark.parametrize("protocol", sorted(DIALOGS))
def test_the_audit_tests_tls_behind_the_upgrade(protocol, tls_cert):
    with upgrading_server(protocol, tls_cert) as port:
        grades = audit(protocol, port, tls_cert)
    assert grades["starttls"] == "pass"
    assert grades["sslv3"] == "pass"
    assert grades["old-tls"] == "pass"
    assert grades["tls1.2"] == "pass"
    assert grades["tls1.3"] == "pass"
    assert grades["weak-ciphers"] == "pass"
    assert grades["forward-secrecy"] == "pass"
    assert grades["cert-key"] == "pass"


@pytest.mark.parametrize("protocol", sorted(DIALOGS))
def test_a_server_that_will_not_upgrade_passes_nothing(protocol, tls_cert):
    with upgrading_server(protocol, tls_cert, refuses=True) as port:
        grades = audit(protocol, port, tls_cert)
    assert grades["starttls"] == "fail"
    tls = {k: v for k, v in grades.items() if k in ("sslv3", "old-tls", "tls1.2", "tls1.3", "weak-ciphers")}
    assert "pass" not in tls.values()


def test_a_server_that_stops_answering_mid_survey_gives_unknown_not_pass(tls_cert):
    with upgrading_server("smtp", tls_cert, only_first=2) as port:
        items = {i.id: i.grade for i in security.tls_items("127.0.0.1", port, 2.0, starttls_protocol="smtp")}
    for ident in ("sslv3", "old-tls", "weak-ciphers", "forward-secrecy"):
        assert items[ident] == "unknown", ident


def test_data_sent_before_the_handshake_is_reported(tls_cert):
    with (
        upgrading_server("smtp", tls_cert, injects=b"250 injected\r\n") as port,
        socket.create_connection(("127.0.0.1", port), timeout=3) as sock,
        pytest.raises(starttls.UpgradeError),
    ):
        starttls.upgrade(sock, "smtp", "127.0.0.1", 3.0)
