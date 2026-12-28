"""Raw TLS handshakes: what a server accepts, independent of what the local OpenSSL can offer."""

from __future__ import annotations

import contextlib
import datetime
import hashlib
import socket
import struct
import threading
import time

import pytest

from conftest import QuietHTTPServer, _Handler, server_tls_context
from netdoctor import security, tlsprobe
from test_x509 import make_cert

HRR = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
ECDHE_GCM = 0xC02F


def grades(items):
    return {i.id: i.grade for i in items}


def details(items):
    return {i.id: f"{i.title} {i.detail}" for i in items}


# ------------------------------------------------------------------ a scripted server
def read_exactly(conn, count):
    """``MSG_WAITALL`` would do this, but Windows refuses it on a socket with a timeout."""
    data = b""
    while len(data) < count:
        part = conn.recv(count - len(data))
        if not part:
            break
        data += part
    return data


def read_hello(conn):
    header = read_exactly(conn, 5)
    body = read_exactly(conn, struct.unpack("!H", header[3:])[0])
    version = struct.unpack("!H", body[4:6])[0]
    at = 39 + body[38]
    n = struct.unpack("!H", body[at : at + 2])[0]
    ciphers = [c for (c,) in struct.iter_unpack("!H", body[at + 2 : at + 2 + n])]
    at += 2 + n
    at += 1 + body[at]
    at += 2
    extensions = {}
    while at + 4 <= len(body):
        kind, size = struct.unpack("!HH", body[at : at + 4])
        extensions[kind] = body[at + 4 : at + 4 + size]
        at += 4 + size
    return version, ciphers, extensions


def record(kind, data):
    return struct.pack("!BHH", kind, 0x0303, len(data)) + data


def handshake(kind, data):
    return bytes([kind]) + len(data).to_bytes(3, "big") + data


def server_hello(version, cipher, extensions=b"", rnd=b"\x07" * 32):
    body = struct.pack("!H", version) + rnd + b"\x00" + struct.pack("!HB", cipher, 0)
    return handshake(2, body + struct.pack("!H", len(extensions)) + extensions)


def certificate_message(chain):
    entries = b"".join(len(der).to_bytes(3, "big") + der for der in chain)
    return handshake(11, len(entries).to_bytes(3, "big") + entries)


@contextlib.contextmanager
def scripted(
    versions=(0x0303,),
    ciphers=(ECDHE_GCM,),
    groups=(),
    chain=(),
    refuse="alert",
    fragment=16000,
    limit=0,
    drop13=0,
    every_other=False,
    stall=0.0,
):
    """A fake TLS server. ``groups`` non-empty means it speaks TLS 1.3."""

    lock, state = threading.Lock(), {"active": 0, "drop13": drop13, "count": 0}

    def reply(conn):
        version, offered, extensions = read_hello(conn)
        if limit:
            time.sleep(0.2)  # hold the slot, so that parallel probes collide
        if 0x002B in extensions:  # a TLS 1.3 hello
            with lock:
                if state["drop13"]:
                    state["drop13"] -= 1
                    return
            wanted = [g for (g,) in struct.iter_unpack("!H", extensions[0x000A][2:])]
            chosen = next((g for g in groups if g in wanted), None)
            if chosen is not None:
                ext = struct.pack("!HHH", 0x002B, 2, 0x0304) + struct.pack("!HHH", 0x0033, 2, chosen)
                conn.sendall(record(22, server_hello(0x0303, 0x1301, ext, HRR)))
                return
        else:
            chosen = next((c for c in ciphers if c in offered), None)
            agreed = max((v for v in versions if v <= version), default=None)  # servers negotiate down
            if agreed is not None and chosen is not None:
                flight = server_hello(agreed, chosen)
                flight += certificate_message(chain) if chain else b""
                flight += handshake(14, b"")
                for i in range(0, len(flight), fragment):
                    conn.sendall(record(22, flight[i : i + fragment]))
                return
        if refuse == "alert":
            conn.sendall(record(21, b"\x02\x28"))

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(32)

    def serve(conn):
        with conn, contextlib.suppress(OSError, IndexError, struct.error):
            conn.settimeout(5)
            with lock:
                state["active"] += 1
                state["count"] += 1
                refused = (limit and state["active"] > limit) or (every_other and state["count"] % 2 == 0)
            try:
                if not refused:  # like a proxy with a per-client connection limit, or a dead backend
                    reply(conn)
                if stall and state["count"] > 2:
                    time.sleep(stall)
            finally:
                with lock:
                    state["active"] -= 1

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = sock.accept()
                threading.Thread(target=serve, args=(conn,), daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()


# ------------------------------------------------------------------ versions and ciphers
def test_a_tidy_tls12_server():
    with scripted() as port:
        items = security.tls_items("127.0.0.1", port, 2)
    got = grades(items)
    assert got["sslv3"] == got["old-tls"] == got["weak-ciphers"] == got["forward-secrecy"] == "pass"
    assert got["tls1.2"] == "pass" and got["tls1.3"] == "warn" and got["pq-key-exchange"] == "info"


def test_a_badly_configured_server():
    ciphers = (ECDHE_GCM, 0x0001, 0x0034, 0x0008, 0x0005, 0x000A, 0x002F)
    with scripted(versions=(0x0300, 0x0301, 0x0303), ciphers=ciphers) as port:
        items = security.tls_items("127.0.0.1", port, 2)
    got, text = grades(items), details(items)
    assert got["sslv3"] == got["old-tls"] == got["weak-ciphers"] == "fail"
    assert got["forward-secrecy"] == "warn"
    for suite in ("RSA_WITH_NULL_MD5", "DH_anon", "EXPORT", "RC4", "3DES"):
        assert suite in text["weak-ciphers"]
    assert "TLS 1.0" in text["old-tls"] and "TLS 1.1" not in text["old-tls"]


def test_triple_des_alone_is_a_warning():
    with scripted(ciphers=(ECDHE_GCM, 0x000A)) as port:
        assert grades(security.tls_items("127.0.0.1", port, 2))["weak-ciphers"] == "warn"


def test_post_quantum_key_exchange_is_detected():
    with scripted(groups=(0x11EC, 0x001D)) as port:
        items = security.tls_items("127.0.0.1", port, 2)
    assert grades(items)["pq-key-exchange"] == "pass" and "X25519MLKEM768" in details(items)["pq-key-exchange"]
    assert grades(items)["tls1.3"] == "pass"


def test_closing_the_connection_counts_as_refusing():
    with scripted(refuse="close") as port:
        got = grades(security.tls_items("127.0.0.1", port, 2))
    assert got["weak-ciphers"] == "pass" and got["sslv3"] == "pass" and got["pq-key-exchange"] == "info"


@contextlib.contextmanager
def odd_server(answer):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(32)
    held = []

    def loop():
        with contextlib.suppress(OSError):
            while True:
                conn, _ = sock.accept()
                held.append(conn)
                if answer is not None:
                    conn.recv(4096)
                    conn.sendall(answer)
                    conn.close()

    threading.Thread(target=loop, daemon=True).start()
    try:
        yield sock.getsockname()[1]
    finally:
        sock.close()
        for conn in held:
            conn.close()


@pytest.mark.parametrize("answer", [None, b"HTTP/1.1 400 Bad Request\r\n\r\n", b""], ids=["silent", "http", "closes"])
def test_nothing_is_concluded_about_a_server_that_does_not_speak_tls(answer):
    with odd_server(answer) as port:
        started = time.monotonic()
        items = security.tls_items("127.0.0.1", port, 1)
    assert set(grades(items).values()) == {"unknown"}
    assert time.monotonic() - started < 8


# ------------------------------------------------------------------ against real OpenSSL
def serve_with(ctx):
    srv = QuietHTTPServer(("127.0.0.1", 0), _Handler)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_openssl_server_is_read_correctly(tls_server, tls_cert):
    import ssl

    der = ssl.PEM_cert_to_DER_cert((tls_cert / "c.pem").read_text())
    items = security.tls_items("127.0.0.1", tls_server, 3)
    got, text = grades(items), details(items)
    assert got["tls1.2"] == got["tls1.3"] == got["old-tls"] == got["sslv3"] == "pass"
    assert got["weak-ciphers"] == got["forward-secrecy"] == "pass" and got["cert-key"] == "pass"
    assert got["certificate"] == "info" and hashlib.sha256(der).hexdigest() in text["certificate"]


def rsa_server_context(folder):
    """Static RSA key exchange needs an RSA key; the shared test certificate is ECDSA."""
    import ssl

    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(65537, 2048)
    pem = ssl.DER_cert_to_PEM_cert(make_cert(key, start=_now(-1)))
    (folder / "c.pem").write_text(pem)
    (folder / "k.pem").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )
    return server_tls_context(folder)


def test_openssl_server_without_forward_secrecy(tmp_path):
    import ssl

    ctx = rsa_server_context(tmp_path)
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_ciphers("AES256-GCM-SHA384")
    srv = serve_with(ctx)
    try:
        got = grades(security.tls_items("127.0.0.1", srv.server_address[1], 3))
    finally:
        srv.shutdown()
        srv.server_close()
    assert got["forward-secrecy"] == "warn" and got["tls1.3"] == "warn"


def test_the_certificate_chain_is_read_across_split_records():
    chain = [make_cert(issuer="Inter CA"), make_cert(subject="Inter CA", ca=True, days=10, start=_now(-1))]
    with scripted(chain=chain, fragment=100) as port:
        survey = tlsprobe.survey("127.0.0.1", port, 3)
    assert survey.chain == chain


def _now(days=0):
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0) + datetime.timedelta(days=days)


# ------------------------------------------------------------------ certificate grading
def test_weak_leaf_key_and_signature_fail():
    from cryptography.hazmat.primitives.asymmetric import rsa

    der = make_cert(rsa.generate_private_key(65537, 1024), start=_now(-1))
    sha256_rsa = bytes.fromhex("2a864886f70d01010b")
    der = der.replace(sha256_rsa, sha256_rsa[:-1] + b"\x05")
    got = grades(security.cert_items([der], _now()))
    assert got["cert-key"] == "fail" and got["cert-signature"] == "fail"


@pytest.mark.parametrize("days,grade", [(10, "warn"), (-1, "fail"), (300, "pass")])
def test_intermediate_certificates_are_watched(days, grade):
    leaf = make_cert(issuer="Inter CA", start=_now(-5))
    inter = make_cert(subject="Inter CA", issuer="Root", ca=True, start=_now(-100), days=100 + days)
    assert grades(security.cert_items([leaf, inter], _now()))["chain-expiry"] == grade


def test_very_long_certificates_are_pointed_out_but_not_failed():
    leaf = make_cert(issuer="Private CA", start=datetime.datetime(2026, 4, 1, tzinfo=datetime.timezone.utc), days=800)
    items = security.cert_items([leaf], _now())
    assert grades(items)["cert-lifetime"] == "info" and "200 days" in details(items)["cert-lifetime"]


def test_unreadable_certificates_are_unknown():
    assert grades(security.cert_items([b"junk"], _now())) == {"certificate": "unknown"}
    assert grades(security.cert_items([], _now())) == {"certificate": "unknown"}


@pytest.mark.parametrize("suite,name", [(0x0001, "NULL"), (0x0034, "DH_anon")])
def test_a_server_that_only_speaks_broken_ciphers_is_still_graded(suite, name):
    with scripted(ciphers=(suite,)) as port:
        items = security.tls_items("127.0.0.1", port, 2)
    assert grades(items)["weak-ciphers"] == "fail" and name in details(items)["weak-ciphers"]


def test_no_modern_protocol_at_all_is_not_a_pass():
    with scripted(versions=(0x0301,)) as port:
        got = grades(security.tls_items("127.0.0.1", port, 2))
    assert got["tls1.2"] == "warn" and got["tls1.3"] == "warn" and got["old-tls"] == "fail"


def test_a_connection_limit_does_not_turn_failures_into_passes():
    with scripted(ciphers=(ECDHE_GCM, 0x0034, 0x002F), limit=2) as port:
        got = grades(security.tls_items("127.0.0.1", port, 3))
    assert got["weak-ciphers"] == "fail" and got["forward-secrecy"] == "warn" and got["tls1.2"] == "pass"


def test_one_dropped_hello_does_not_mean_tls13_is_missing():
    with scripted(groups=(0x11EC,), drop13=1) as port:
        got = grades(security.tls_items("127.0.0.1", port, 2))
    assert got["tls1.3"] == "pass" and got["pq-key-exchange"] == "pass"


@pytest.mark.parametrize("suite,name", [(0xC015, "ECDH_anon_WITH_NULL"), (0x003B, "NULL"), (0x0046, "DH_anon")])
def test_every_unauthenticated_or_unencrypted_suite_is_tried(suite, name):
    with scripted(ciphers=(ECDHE_GCM, suite)) as port:
        items = security.tls_items("127.0.0.1", port, 2)
    assert grades(items)["weak-ciphers"] == "fail" and name in details(items)["weak-ciphers"]


@pytest.mark.parametrize("suite", [0x000A, 0x0041, 0x00BA, 0xC050, 0xC0A0, 0xC07A, 0x0031])
def test_every_kind_of_key_exchange_without_forward_secrecy_is_tried(suite):
    with scripted(ciphers=(ECDHE_GCM, suite)) as port:
        assert grades(security.tls_items("127.0.0.1", port, 2))["forward-secrecy"] == "warn"


@pytest.mark.parametrize("suite", [0x0045, 0xC061, 0xC0AE, 0x00A2])
def test_a_server_with_only_unusual_forward_secret_suites_is_read(suite):
    with scripted(ciphers=(suite,)) as port:
        got = grades(security.tls_items("127.0.0.1", port, 2))
    assert got["tls1.2"] == "pass" and got["forward-secrecy"] == "pass" and got["weak-ciphers"] == "pass"


def test_no_offer_is_longer_than_old_servers_can_read():
    with_fs = [s for s in tlsprobe.STATIC_RSA.values() if s.startswith(("DHE", "ECDHE"))]
    assert not with_fs and len(tlsprobe.STATIC_RSA) > 40
    assert all(len(chunk) <= 100 for chunk in tlsprobe._chunks(tuple(tlsprobe.STATIC_RSA)))


@pytest.mark.parametrize("attempt", range(3))
def test_a_dead_backend_behind_a_balancer_does_not_turn_failures_into_passes(attempt):
    with scripted(ciphers=(ECDHE_GCM, 0x0034, 0x002F), every_other=True) as port:
        got = grades(security.tls_items("127.0.0.1", port, 2))
    assert got["weak-ciphers"] in ("fail", "unknown") and got["forward-secrecy"] in ("warn", "unknown")
    assert got["tls1.2"] in ("pass", "unknown")


def test_a_server_that_stalls_cannot_hold_the_audit_for_long():
    with scripted(refuse="close", stall=0.9) as port:
        started = time.monotonic()
        security.tls_items("127.0.0.1", port, 1)
    assert time.monotonic() - started < 16


@pytest.mark.parametrize("suite", [0xC0AA, 0xC0AB])
def test_psk_dhe_suites_are_offered(suite):
    with scripted(ciphers=(suite,)) as port:
        assert grades(security.tls_items("127.0.0.1", port, 2))["tls1.2"] == "pass"
