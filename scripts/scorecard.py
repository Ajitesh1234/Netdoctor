#!/usr/bin/env python3
"""How often does NetDoctor name the right cause?

Each scenario is a situation with a known answer. ``live`` scenarios break a real server on
127.0.0.1 and run a full check against it. ``simulated`` ones feed the analysis the measurements
that a situation would produce, for faults that cannot be created without control of a network
(packet loss, a blocking resolver, a dead internet line).

This measures these scenarios only. It is not a measure of accuracy on the real internet.

python scripts/scorecard.py        # needs the dev extra (cryptography); no internet
"""

from __future__ import annotations

import contextlib
import datetime
import http.server
import ipaddress
import socket
import ssl
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from netdoctor import analysis, verdict
from netdoctor.api import diagnose
from netdoctor.config import Config
from netdoctor.models import (
    DnsResult,
    HttpHop,
    HttpResult,
    IcmpResult,
    ReferenceResult,
    ResolverAnswer,
    Status,
    TargetReport,
    TcpResult,
    TlsResult,
)

IP, IP2, IP6 = "93.184.216.34", "93.184.216.35", "2606:2800:220:1::1"
CFG = Config(icmp=False, reference=(), dns_compare=False, samples=2, timeout=2.0)


@dataclass
class Result:
    name: str
    kind: str  # "live" or "simulated"
    expected: str  # culprit; "none" means everything is fine
    got: str
    correct: bool


# ------------------------------------------------------------------ servers to break
class _Web(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args: object) -> None:
        pass

    def do_GET(self) -> None:
        if self.path == "/slow":
            time.sleep(0.6)
        code = {"/ok": 200, "/slow": 200, "/boom": 503, "/limited": 429}.get(self.path, 404)
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request: Any, client_address: Any) -> None:
        pass


@contextlib.contextmanager
def web(context: ssl.SSLContext | None = None) -> Iterator[int]:
    srv = _Server(("127.0.0.1", 0), _Web)
    if context:
        srv.socket = context.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv.server_address[1]
    finally:
        srv.shutdown()
        srv.server_close()


@contextlib.contextmanager
def tcp(greeting: bytes = b"", answer: bytes = b"", silent: bool = False) -> Iterator[int]:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(32)

    def client(conn: socket.socket) -> None:
        with conn, contextlib.suppress(OSError):
            conn.settimeout(3)
            if greeting:
                conn.sendall(greeting)
            while True:
                if not conn.recv(4096):
                    return
                if not silent:
                    conn.sendall(answer)

    def accept() -> None:
        with contextlib.suppress(OSError):
            while True:
                threading.Thread(target=client, args=(srv.accept()[0],), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    try:
        yield srv.getsockname()[1]
    finally:
        srv.close()


@contextlib.contextmanager
def closed() -> Iterator[int]:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = int(s.getsockname()[1])
    yield port


def certificate(folder: Path, name: str, start_days: int, end_days: int, host: str = "127.0.0.1") -> ssl.SSLContext:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    try:
        alt: x509.GeneralName = x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        alt = x509.DNSName(host)
    usage = dict.fromkeys(
        ("content_commitment", "key_encipherment", "data_encipherment", "key_agreement", "encipher_only",
         "decipher_only"), False)  # fmt: skip
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + datetime.timedelta(days=start_days))
        .not_valid_after(now + datetime.timedelta(days=end_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True, **usage), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .add_extension(x509.SubjectAlternativeName([alt]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem, keyfile = folder / f"{name}.pem", folder / f"{name}.key"
    pem.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    keyfile.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_cert_chain(pem, keyfile)
    return context


# ------------------------------------------------------------------ live scenarios
def _check(target: str, **options: Any) -> TargetReport:
    return diagnose(target, CFG, **options)


def live_scenarios(folder: Path) -> list[tuple[str, str, Callable[[], TargetReport]]]:
    good = certificate(folder, "good", -1, 90)
    short = certificate(folder, "short", 0, 6)
    expired = certificate(folder, "expired", -90, -1)
    other = certificate(folder, "other", -1, 90, host="other.test")

    def site(path: str = "/ok", **options: Any) -> Callable[[], TargetReport]:
        def go() -> TargetReport:
            with web() as port:
                return _check(f"http://127.0.0.1:{port}{path}", **options)

        return go

    def secure(context: ssl.SSLContext, ca: str | None) -> Callable[[], TargetReport]:
        def go() -> TargetReport:
            with web(context) as port:
                return _check(f"https://127.0.0.1:{port}/ok", ca_bundle=str(folder / f"{ca}.pem") if ca else None)

        return go

    def service(scheme: str, **server: Any) -> Callable[[], TargetReport]:
        def go() -> TargetReport:
            with tcp(**server) as port:
                return _check(f"{scheme}://127.0.0.1:{port}")

        return go

    def off() -> TargetReport:
        with closed() as port:
            return _check(f"http://127.0.0.1:{port}/")

    return [
        ("working website", "none", site()),
        ("working HTTPS website", "none", secure(good, "good")),
        ("fresh 6-day certificate", "none", secure(short, "short")),
        ("working SSH server", "none", service("ssh", greeting=b"SSH-2.0-OpenSSH_9.6\r\n")),
        ("working Redis server", "none", service("redis", answer=b"+PONG\r\n")),
        ("password-protected Redis", "none", service("redis", answer=b"-NOAUTH Authentication required.\r\n")),
        ("server switched off", "website", off),
        ("server error (503)", "website", site("/boom")),
        ("page not found", "website", site("/missing")),
        ("too many requests (429)", "website", site("/limited")),
        ("slow page", "website", site("/slow", ttfb_warn_ms=200.0)),
        ("expired certificate", "website", secure(expired, "expired")),
        ("certificate for another name", "website", secure(other, "other")),
        ("self-signed certificate", "website", secure(good, None)),
        ("web server on the SSH port", "website", service("ssh", answer=b"HTTP/1.1 400 Bad Request\r\n\r\n")),
        ("service that never answers", "website", service("ssh", silent=True)),
    ]


# ------------------------------------------------------------------ simulated scenarios
def _tcp(ok: bool = True, address: str = IP, kind: str = "timeout", avg: float = 20.0, loss: float = 0.0) -> TcpResult:
    family = "ipv6" if ":" in address else "ipv4"
    if ok:
        return TcpResult(443, address, family, 5, round(5 * (1 - loss / 100)), loss, avg_ms=avg, jitter_ms=1.0)
    return TcpResult(443, address, family, 5, 0, 100.0, error="e", error_kind=kind)


def _refs(ok: bool = True, avg: float = 15.0, loss: float = 0.0) -> list[ReferenceResult]:
    return [ReferenceResult(e, ok, avg if ok else None, loss if ok else 100.0) for e in ("1.1.1.1:443", "8.8.8.8:443")]


def _redirected() -> HttpResult:
    hops = [HttpHop("https://x/", 302, "Found", 5, 20), HttpHop("https://x/home", 200, "OK", 5, 50)]
    return HttpResult(True, "https", "https://x/home", 200, "OK", 5, 50, 90, hops=hops)


def _no_dns(kind: str, public: ResolverAnswer) -> DnsResult:
    return DnsResult(False, error="e", error_kind=kind, public=[public])


def _answers(system: str, other: str, verified: dict[str, str]) -> DnsResult:
    return DnsResult(
        True,
        [system],
        10.0,
        public=[
            ResolverAnswer("1.1.1.1", True, [other]),
            ResolverAnswer("doh:dns.google", True, [other], transport="doh"),
        ],
        verified=verified,
    )


def simulated(**setup: Any) -> Callable[[], TargetReport]:
    def go() -> TargetReport:
        rep = TargetReport("x", "x.test")
        rep.dns = DnsResult(True, [IP], 10.0)
        rep.tcp = [_tcp()]
        for key, value in setup.items():
            setattr(rep, key, value)
        analysis.analyze(rep, Config())
        rep.verdict = verdict.decide(rep)
        return rep

    return go


def simulated_scenarios() -> list[tuple[str, str, Callable[[], TargetReport]]]:
    found = ResolverAnswer("1.1.1.1", True, [IP])
    missing = ResolverAnswer("1.1.1.1", False, rcode=3, error_kind="nxdomain")
    both = DnsResult(True, [IP, IP6], 10.0)
    return [
        (
            "your network has no IPv6",
            "none",
            simulated(dns=both, tcp=[_tcp(), _tcp(False, IP6, "unreachable")], local_ipv6=False),
        ),
        (
            "CDN gives everyone different addresses",
            "none",
            simulated(dns=_answers(IP, IP2, {IP: "valid", IP2: "valid"})),
        ),
        ("firewall ignores ping", "none", simulated(icmp=IcmpResult(True, sent=5, received=0, loss_pct=100.0))),
        (
            "some pings lost, connections fine",
            "none",
            simulated(icmp=IcmpResult(True, sent=5, received=4, loss_pct=20.0, avg_ms=20.0)),
        ),
        ("redirect then page works", "none", simulated(http=_redirected())),
        (
            "internal site on a private address",
            "none",
            simulated(dns=DnsResult(True, ["10.0.0.8"], 5.0), tcp=[_tcp(address="10.0.0.8")]),
        ),
        ("packet loss on your line", "your_network", simulated(tcp=[_tcp(loss=40.0)], reference=_refs(loss=40.0))),
        ("packet loss towards this site only", "path", simulated(tcp=[_tcp(loss=40.0)], reference=_refs())),
        ("blocked by your DNS", "your_dns", simulated(dns=_no_dns("nxdomain", found), tcp=[])),
        ("your DNS is not answering", "your_dns", simulated(dns=_no_dns("timeout", found), tcp=[])),
        (
            "DNS gives a fake address",
            "your_dns",
            simulated(dns=_answers(IP2, IP, {IP2: "invalid", IP: "valid"}), tcp=[_tcp(address=IP2)]),
        ),
        ("name does not exist", "website", simulated(dns=_no_dns("nxdomain", missing), tcp=[])),
        ("your internet is down", "your_network", simulated(tcp=[_tcp(False)], reference=_refs(False))),
        (
            "site needs IPv6, you have none",
            "your_network",
            simulated(dns=DnsResult(True, [IP6], 10.0), tcp=[_tcp(False, IP6, "unreachable")], local_ipv6=False),
        ),
        ("slow everywhere", "your_network", simulated(tcp=[_tcp(avg=900)], reference=_refs(avg=800))),
        ("slow to this site only", "path", simulated(tcp=[_tcp(avg=900)], reference=_refs())),
        ("no route to this server", "path", simulated(tcp=[_tcp(False, kind="unreachable")], reference=_refs())),
        ("connection cut during TLS", "path", simulated(tls=TlsResult(False, error_kind="reset"))),
        (
            "one of two servers is down",
            "website",
            simulated(dns=DnsResult(True, [IP, IP2], 10.0), tcp=[_tcp(), _tcp(False, IP2)]),
        ),
        ("server silent, other sites fine", "website", simulated(tcp=[_tcp(False)], reference=_refs())),
        ("server silent, nothing to compare", "unknown", simulated(tcp=[_tcp(False)])),
    ]


# ------------------------------------------------------------------ running and reporting
def _judge(name: str, kind: str, expected: str, check: Callable[[], TargetReport]) -> Result:
    rep = check()
    got = rep.verdict.culprit.value if rep.verdict else "no verdict"
    healthy = rep.status is Status.HEALTHY
    correct = got == expected and healthy == (expected == "none")
    if got == expected and not correct:
        got += f" but status {rep.status.value}"
    return Result(name, kind, expected, got, correct)


def run() -> list[Result]:
    with tempfile.TemporaryDirectory() as tmp:
        results = [_judge(n, "live", e, c) for n, e, c in live_scenarios(Path(tmp))]
    return results + [_judge(n, "simulated", e, c) for n, e, c in simulated_scenarios()]


def report(results: list[Result]) -> str:
    out = [f"{'scenario':<42}{'how':<11}{'expected':<14}result"]
    for r in results:
        out.append(f"{r.name:<42}{r.kind:<11}{r.expected:<14}{'ok' if r.correct else 'WRONG: ' + r.got}")
    healthy = [r for r in results if r.expected == "none"]
    broken = [r for r in results if r.expected != "none"]
    out += [
        "",
        f"Correct: {sum(r.correct for r in results)} of {len(results)}",
        f"  healthy situations left alone: {sum(r.correct for r in healthy)} of {len(healthy)}",
        f"  faults blamed on the right side: {sum(r.correct for r in broken)} of {len(broken)}",
        "These are the scenarios above only, not a measure of accuracy on the real internet.",
    ]
    return "\n".join(out)


def main() -> int:
    results = run()
    print(report(results))
    return 0 if all(r.correct for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
