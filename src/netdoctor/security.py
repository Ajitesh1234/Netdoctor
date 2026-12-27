"""Security audit of a site you are responsible for, and a polite port check.

Every item is graded ``pass``, ``warn``, ``fail`` or ``unknown``. **Anything that could not be
tested is** ``unknown`` - never reported as a failure or as a pass. Nothing here exploits or
authenticates; only scan hosts you own or have permission to test.
"""

from __future__ import annotations

import datetime
import functools
import http.client
import logging
import os
import re
import socket
import ssl
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit

from . import netguard, records, tlsprobe, x509
from .checks.util import classify_exception, classify_gaierror, deadline
from .config import Config
from .models import AuditItem, HttpResult, PortResult, TargetReport
from .target import Target, is_local_name

__all__ = ["AuditItem", "PortResult", "dns_items", "header_items", "parse_ports", "port_items", "run_audit",
           "scan_ports", "tls_items"]  # fmt: skip

HSTS_MIN_AGE = 180 * 86400
MAX_PORTS = 1024

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 135: "msrpc",
    139: "netbios", 143: "imap", 389: "ldap", 443: "https", 445: "smb", 465: "smtps", 587: "submission",
    636: "ldaps", 993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 1883: "mqtt", 2375: "docker-api",
    3000: "web-dev", 3306: "mysql", 3389: "rdp", 5432: "postgres", 5672: "amqp", 5900: "vnc", 6379: "redis",
    8000: "http-alt", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch", 11211: "memcached",
    27017: "mongodb",
}  # fmt: skip
_EXPOSED_FAIL = {23: "Telnet sends passwords in clear text.", 2375: "An open Docker API gives full control of the host.",
                 6379: "Redis should not be reachable from untrusted networks.",
                 9200: "Elasticsearch should not be reachable from untrusted networks.",
                 11211: "Memcached has no access control.", 27017: "MongoDB should not be public."}  # fmt: skip
_EXPOSED_WARN = {21: "FTP can send passwords in clear text.", 445: "File sharing should stay inside your network.",
                 1433: "Databases are best kept private.", 1521: "Databases are best kept private.",
                 3306: "Databases are best kept private.", 3389: "Remote Desktop is a frequent attack target.",
                 5432: "Databases are best kept private.", 5900: "VNC is often weakly protected."}  # fmt: skip

log = logging.getLogger(__name__)


def _clip(text: str, limit: int = 500) -> str:
    """Keep long values readable, and say so when something was cut."""
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


# --------------------------------------------------------------------------- ports
def parse_ports(spec: str) -> tuple[int, ...]:
    """``"common"`` or a list such as ``"22,80,8000-8010"`` (at most 1024 ports)."""
    if spec.strip().lower() == "common":
        return tuple(sorted(SERVICE_NAMES))
    ports: set[int] = set()
    for part in spec.split(","):
        low, dash, high = part.strip().partition("-")
        if not low.isdigit() or (dash and not high.isdigit()):
            raise ValueError(f"invalid port list: {spec!r} (use e.g. 22,80,8000-8010 or 'common')")
        first, last = int(low), int(high or low)
        if not 1 <= first <= last <= 65535 or last - first >= MAX_PORTS:
            raise ValueError(f"invalid port range: {part.strip()!r}")
        ports.update(range(first, last + 1))
    if len(ports) > MAX_PORTS:
        raise ValueError(f"at most {MAX_PORTS} ports per run")
    return tuple(sorted(ports))


def _port_state(address: str, port: int, timeout: float) -> PortResult:
    try:
        with socket.create_connection((address, port), timeout=timeout):
            state = "open"
    except OSError as exc:
        state = "closed" if classify_exception(exc) == "refused" else "filtered"
    return PortResult(port, state, SERVICE_NAMES.get(port, ""))


def scan_ports(address: str, ports: list[int] | tuple[int, ...], timeout: float) -> list[PortResult]:
    """Plain TCP connect check, at most 32 at a time."""
    with ThreadPoolExecutor(max_workers=max(1, min(32, len(ports)))) as pool:
        return list(pool.map(lambda p: _port_state(address, p, timeout), ports))


def port_items(results: list[PortResult]) -> list[AuditItem]:
    items = []
    for r in results:
        if r.state != "open":
            continue
        for table, grade in ((_EXPOSED_FAIL, "fail"), (_EXPOSED_WARN, "warn")):
            if r.port in table:
                items.append(
                    AuditItem(
                        f"port-{r.port}",
                        "ports",
                        grade,
                        f"Port {r.port} ({r.service}) is open",
                        table[r.port],
                        "Block it with a firewall unless it must be reachable.",
                    )
                )
    return items


# --------------------------------------------------------------------------- TLS versions
def tls_items(host: str, port: int, timeout: float, public_only: bool = False) -> list[AuditItem]:
    """Protocol versions, cipher suites, key exchange and certificate, from raw handshakes."""
    found = tlsprobe.survey(host, port, timeout, public_only)
    items: list[AuditItem] = []

    def add(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> None:
        items.append(AuditItem(ident, "tls", grade, title, detail, fix))

    def state(version: int) -> bool | None:
        return found.versions.get(version)

    no_answer = "" if found.reachable else "The server did not answer a TLS handshake."

    ssl3 = state(tlsprobe.SSL3)
    if ssl3:
        add("sslv3", "fail", "SSL 3.0 accepted", "Broken (POODLE, RFC 7568).", "Disable SSL 3.0 on the server.")
    elif ssl3 is False:
        add("sslv3", "pass", "SSL 3.0 is refused")
    else:
        add("sslv3", "unknown", "Could not test SSL 3.0", no_answer)

    olds = {"TLS 1.0": state(tlsprobe.TLS10), "TLS 1.1": state(tlsprobe.TLS11)}
    accepted = [name for name, ok in olds.items() if ok]
    if accepted:
        add("old-tls", "fail", f"Old {' and '.join(accepted)} accepted",
            "These versions are deprecated (RFC 8996).", "Disable them on the server.")  # fmt: skip
    elif all(ok is False for ok in olds.values()):
        add("old-tls", "pass", "TLS 1.0 and 1.1 are refused")
    else:
        add("old-tls", "unknown", "Could not test TLS 1.0/1.1", no_answer)

    for ident, version, label, missing in (
        ("tls1.2", tlsprobe.TLS12, "TLS 1.2", "pass" if state(tlsprobe.TLS13) else "warn"),
        ("tls1.3", tlsprobe.TLS13, "TLS 1.3", "warn"),
    ):
        if state(version):
            add(ident, "pass", f"{label} supported")
        elif state(version) is False:
            add(
                ident,
                missing,
                f"{label} not supported",
                "",
                f"Enable {label} on the server." if missing == "warn" else "",
            )
        else:
            add(ident, "unknown", f"Could not test {label}", no_answer)

    weak = {name: suite for name, suite in found.weak.items() if isinstance(suite, str)}
    if weak:
        grade = "warn" if set(weak) == {"3des"} else "fail"
        add("weak-ciphers", grade, "Weak cipher suites accepted", ", ".join(weak.values()),
            "Remove these suites from the server configuration.")  # fmt: skip
    elif found.weak and all(v is False for v in found.weak.values()):
        add("weak-ciphers", "pass", "No NULL, anonymous, export, RC4, DES or 3DES cipher suites")
    else:
        add("weak-ciphers", "unknown", "Could not test for weak cipher suites", no_answer)

    if isinstance(found.static_rsa, str):
        add("forward-secrecy", "warn", "Accepts connections without forward secrecy",
            f"{found.static_rsa}: traffic recorded today can be read if the key leaks later.",
            "Allow only ECDHE or DHE key exchange.")  # fmt: skip
    elif found.static_rsa is False:
        add("forward-secrecy", "pass", "Forward secrecy is required")
    else:
        add("forward-secrecy", "unknown", "Could not test forward secrecy", no_answer)

    if isinstance(found.pq, str):
        add("pq-key-exchange", "pass", "Post-quantum key exchange supported", found.pq)
    elif found.pq is False:
        add("pq-key-exchange", "info", "No post-quantum key exchange",
            "Recorded traffic could be decrypted by a future quantum computer.",
            "Enable X25519MLKEM768 (needs TLS 1.3).")  # fmt: skip
    else:
        add("pq-key-exchange", "unknown", "Could not test post-quantum key exchange", no_answer)

    return items + cert_items(found.chain, datetime.datetime.now(datetime.timezone.utc))


# --------------------------------------------------------------------------- certificates
def _lifetime_limit(issued: datetime.datetime) -> int:
    """Longest validity a publicly trusted CA may give (CA/Browser Forum ballot SC-081)."""
    day = issued.date()
    if day >= datetime.date(2029, 3, 15):
        return 47
    if day >= datetime.date(2027, 3, 15):
        return 100
    return 200 if day >= datetime.date(2026, 3, 15) else 398


def cert_items(chain: list[bytes], now: datetime.datetime) -> list[AuditItem]:
    """Grade the certificates the server sent, leaf first."""

    def item(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> AuditItem:
        return AuditItem(ident, "certificate", grade, title, detail, fix)

    try:
        certs = [x509.parse(der) for der in chain]
    except ValueError:
        certs = []
    if not certs:
        return [item("certificate", "unknown", "The certificate could not be read")]
    leaf = certs[0]
    key = f"{leaf.key_type} {leaf.key_bits} bit" if leaf.key_bits else leaf.key_type
    detail = (
        f"issued by {leaf.issuer or 'unknown'}; {key}; {leaf.signature}; valid until {leaf.not_after:%Y-%m-%d}; "
        f"SHA-256 {leaf.sha256}; names: {_clip(', '.join(leaf.names), 200) or 'none'}"
    )
    items = [item("certificate", "info", f"Certificate for {leaf.subject or 'unnamed'}", detail)]

    weak_key = (leaf.key_type == "RSA" and leaf.key_bits < 2048) or (leaf.key_type == "EC" and 0 < leaf.key_bits < 256)
    if weak_key:
        items.append(item("cert-key", "fail", "The certificate key is too small", key,
                          "Use RSA 2048 bits or more, or ECDSA P-256."))  # fmt: skip
    elif leaf.key_bits or leaf.key_type.startswith("ML-DSA"):
        items.append(item("cert-key", "pass", "Certificate key size is adequate", key))
    else:
        items.append(item("cert-key", "unknown", "Unfamiliar certificate key type", key))

    # a root's signature on itself is never checked, so it does not matter
    signed = [leaf, *(c for c in certs[1:] if not c.self_issued)]
    broken = sorted({c.signature for c in signed if c.signature.startswith(("SHA1-", "MD5-", "MD2-"))})
    if broken:
        items.append(item("cert-signature", "fail", "Certificate signed with a broken hash", ", ".join(broken),
                          "Reissue with SHA-256 or better."))  # fmt: skip
    else:
        items.append(item("cert-signature", "pass", "Certificate signature algorithm is sound", leaf.signature))

    above = [c for c in certs[1:] if not c.self_issued]
    if above:
        soonest = min(above, key=lambda c: c.not_after)
        left = (soonest.not_after - now).total_seconds() / 86400
        when = f"{soonest.subject}: {soonest.not_after:%Y-%m-%d}"
        fix = "Install the current intermediate certificate from your CA."
        if left < 0:
            items.append(item("chain-expiry", "fail", "An intermediate certificate has expired", when, fix))
        elif left < 30:
            items.append(item("chain-expiry", "warn", "An intermediate certificate expires soon", when, fix))
        else:
            items.append(item("chain-expiry", "pass", "Intermediate certificates are in date", when))

    limit = _lifetime_limit(leaf.not_before)
    if not leaf.self_issued and leaf.not_after - leaf.not_before > datetime.timedelta(days=limit, seconds=1):
        days = (leaf.not_after - leaf.not_before).days
        items.append(item("cert-lifetime", "info", "Longer-lived than a public CA may issue",
                          f"Valid for {days} days; public certificates issued then are limited to {limit} days. "
                          "Private CAs are not bound by this."))  # fmt: skip
    return items


# --------------------------------------------------------------------------- HTTP headers
def header_items(headers: list[tuple[str, str]]) -> list[AuditItem]:
    """Grade response headers of an HTTPS page. Cookie *values* are never read into the result."""
    first: dict[str, str] = {}
    cookies: list[str] = []
    for name, value in headers:
        key = name.lower()
        if key == "set-cookie":
            cookies.append(value)
        first.setdefault(key, value)
    items: list[AuditItem] = []

    def add(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> None:
        items.append(AuditItem(ident, "http", grade, title, detail, fix))

    hsts = first.get("strict-transport-security", "")
    age = re.search(r"max-age\s*=\s*\"?(\d+)", hsts, re.I)
    # capped: a header with thousands of digits must not stop the audit
    seconds = int(age.group(1).lstrip("0")[:12] or "0") if age else 0
    fix = "Send Strict-Transport-Security: max-age=31536000"
    if not seconds:
        add("hsts", "fail", "HSTS is not enabled", "Visitors can be downgraded to unencrypted HTTP.", fix)
    elif seconds < HSTS_MIN_AGE:
        add("hsts", "warn", "HSTS lifetime is short", f"max-age is {seconds} seconds.", fix)
    else:
        add("hsts", "pass", "HSTS enabled")

    csp = first.get("content-security-policy", "")
    if not csp:
        add("csp", "warn", "No Content-Security-Policy", "Limits the damage of injected scripts.", "Define a policy.")
    elif _allows_inline_scripts(csp):
        add("csp", "warn", "Content-Security-Policy allows inline scripts",
            "'unsafe-inline' lets injected scripts run.", "Use nonces or hashes instead.")  # fmt: skip
    else:
        add("csp", "pass", "Content-Security-Policy set")
    nosniff = first.get("x-content-type-options", "").strip().lower() == "nosniff"
    add("nosniff", "pass" if nosniff else "warn", "MIME sniffing disabled" if nosniff else "MIME sniffing allowed",
        "", "" if nosniff else "Send X-Content-Type-Options: nosniff")  # fmt: skip
    framed = "x-frame-options" in first or "frame-ancestors" in csp
    add("framing", "pass" if framed else "warn", "Framing is restricted" if framed else "Page can be framed by others",
        "" if framed else "Allows clickjacking.", "" if framed else "Add CSP frame-ancestors.")  # fmt: skip
    referrer = "referrer-policy" in first
    add("referrer", "pass" if referrer else "info", "Referrer-Policy set" if referrer else "No Referrer-Policy")

    weak: dict[str, list[str]] = {}
    for cookie in cookies:
        pair = cookie.split(";", 1)[0]
        # without "=" the whole thing may be the secret value, so it is never shown
        name = pair.split("=", 1)[0].strip()[:60] if "=" in pair else "(unnamed)"
        flags = {p.split("=", 1)[0].strip().lower() for p in cookie.split(";")[1:]}
        missing = [f for f in ("Secure", "HttpOnly", "SameSite") if f.lower() not in flags]
        if missing:
            weak[name] = missing
    if weak:
        grade = "fail" if any("Secure" in m for m in weak.values()) else "warn"
        detail = "; ".join(f"{n}: missing {', '.join(m)}" for n, m in weak.items())
        add("cookies", grade, "Cookies lack protective flags", detail, "Add Secure, HttpOnly and SameSite.")
    elif cookies:
        add("cookies", "pass", "Cookies are protected")

    leaks = [v for k, v in headers if k.lower() in ("server", "x-powered-by") and re.search(r"\d+\.\d+", v)]
    add("server-version", "warn" if leaks else "pass",
        "Software versions are disclosed" if leaks else "No software versions disclosed",
        _clip(", ".join(leaks)), "Hide version numbers." if leaks else "")  # fmt: skip
    return items


def _exchange(
    scheme: str,
    host: str,
    port: int,
    path: str,
    cfg: Config,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    limit: int = 0,
) -> tuple[int, list[tuple[str, str]], bytes]:
    """One request without following redirects; ``limit`` bytes of the body are kept."""
    ctx = None
    if scheme == "https":
        ctx = ssl.create_default_context(cafile=cfg.ca_bundle)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = netguard.http_connection(host, port, cfg.timeout, ctx, cfg.public_only)
    try:
        conn.connect()
        with deadline(conn.sock, cfg.timeout * 2):
            sent = {"User-Agent": "netdoctor-audit", "Connection": "close", **(headers or {})}
            conn.request(method, path, headers=sent)
            resp = conn.getresponse()
            return resp.status, resp.getheaders(), resp.read(limit) if limit else b""
    finally:
        conn.close()


def _get(scheme: str, host: str, port: int, path: str, cfg: Config) -> tuple[int, list[tuple[str, str]]]:
    return _exchange(scheme, host, port, path, cfg)[:2]


# --------------------------------------------------------------------------- web probes
CORS_ORIGIN = "https://cors-probe.invalid"


def _allows_inline_scripts(policy: str) -> bool:
    directives: dict[str, list[str]] = {}
    for part in policy.lower().split(";"):
        words = part.split()
        if words:
            directives.setdefault(words[0], words[1:])
    sources = directives.get("script-src", directives.get("default-src", []))
    # browsers ignore 'unsafe-inline' once a nonce, hash or 'strict-dynamic' is present
    overridden = any(
        s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) or s == "'strict-dynamic'" for s in sources
    )
    return "'unsafe-inline'" in sources and not overridden


def cors_item(headers: list[tuple[str, str]]) -> AuditItem:
    """Grade the answer to a request that claimed to come from :data:`CORS_ORIGIN`."""
    values = {name.lower(): value.strip() for name, value in headers}
    origin = values.get("access-control-allow-origin", "")
    credentials = values.get("access-control-allow-credentials", "").lower() == "true"
    fix = "Allow only the origins you trust, from a fixed list."

    def item(grade: str, title: str, detail: str = "", advice: str = "") -> AuditItem:
        return AuditItem("cors", "http", grade, title, detail, advice)

    if credentials and origin == CORS_ORIGIN:
        return item("fail", "Any website can read this page as the logged-in visitor",
                    "The server echoes the caller's origin and allows credentials.", fix)  # fmt: skip
    if credentials and origin == "null":
        return item("warn", "CORS trusts the 'null' origin with credentials", "Sandboxed frames send it.", fix)
    if origin == CORS_ORIGIN:
        return item("info", "CORS allows any origin, without cookies", "Fine for public data only.")
    return item("pass", "CORS does not expose logged-in data to other sites")


def security_txt_item(status: int, body: bytes, now: datetime.datetime) -> AuditItem:
    """RFC 9116: where to report a security problem."""

    def item(grade: str, title: str, detail: str = "", fix: str = "") -> AuditItem:
        return AuditItem("security-txt", "http", grade, title, detail, fix)

    fields: dict[str, str] = {}
    for line in body.decode("utf-8", "replace").splitlines():
        name, sep, value = line.partition(":")
        if sep and not line.startswith("#"):
            fields.setdefault(name.strip().lower(), value.strip())
    if status == 200 and "contact" in fields:
        fix = "Add an 'Expires:' line with a future date."
        expires = fields.get("expires", "")
        try:
            when = datetime.datetime.fromisoformat(expires.upper().replace("Z", "+00:00"))
            if when.tzinfo is None:
                raise ValueError("no time zone")
        except ValueError:
            return item("warn", "security.txt has no readable expiry date", _clip(expires, 100), fix)
        if when < now:
            return item("warn", "security.txt has expired", _clip(expires, 100), fix)
        return item("pass", "security.txt published", _clip(fields["contact"], 200))
    if status in (200, 404, 410):
        return item("info", "No security.txt", "Researchers have no stated way to report a problem (RFC 9116).")
    return item("unknown", "Could not check security.txt", f"HTTP {status}")


def _probe_items(host: str, port: int, path: str, cfg: Config, page_status: int) -> list[AuditItem]:
    """Three harmless extra requests to the page that was just graded."""
    errors = (OSError, ValueError, http.client.HTTPException)
    items: list[AuditItem] = []
    turned_away = True  # until an ordinary request is seen to get through
    try:
        status, headers, _ = _exchange("https", host, port, path, cfg, headers={"Origin": CORS_ORIGIN})
        turned_away = not (200 <= status < 300 or status == page_status)
        found = cors_item(headers)
        # a dangerous answer counts wherever it appears; a safe one only from the page itself
        if found.grade == "pass" and turned_away:
            found = AuditItem("cors", "http", "unknown", "Could not test CORS", f"HTTP {status}", "")
        items.append(found)
    except errors as exc:
        items.append(AuditItem("cors", "http", "unknown", "Could not test CORS", type(exc).__name__, ""))

    marker = os.urandom(8).hex()
    try:
        status, _, body = _exchange(
            "https", host, port, path, cfg, "TRACE", {"X-Netdoctor-Trace": marker}, limit=16_384
        )
        if status == 200 and marker.encode() in body:
            items.append(AuditItem("http-trace", "http", "warn", "HTTP TRACE is enabled",
                                   "The server echoes requests back, headers included.", "Disable TRACE."))  # fmt: skip
        elif status in (200, 405, 501) or (status in (400, 403, 404) and not turned_away):
            items.append(AuditItem("http-trace", "http", "pass", "HTTP TRACE is off", "", ""))
        else:  # busy, broken or redirecting: it has not said no
            items.append(AuditItem("http-trace", "http", "unknown", "Could not test TRACE", f"HTTP {status}", ""))
    except errors as exc:
        items.append(AuditItem("http-trace", "http", "unknown", "Could not test TRACE", type(exc).__name__, ""))

    try:
        url = f"https://{f'[{host}]' if ':' in host else host}:{port}/.well-known/security.txt"
        for _hop in range(3):
            parts = urlsplit(url)
            status, headers, body = _exchange(
                "https", parts.hostname or host, parts.port or 443, parts.path or "/", cfg, limit=65_536
            )
            location = next((v for k, v in headers if k.lower() == "location"), "")
            if not (300 <= status < 400 and location):
                break
            url = urljoin(url, location)
            if not url.startswith("https://"):
                break
        items.append(security_txt_item(status, body, datetime.datetime.now(datetime.timezone.utc)))
    except errors as exc:
        items.append(AuditItem("security-txt", "http", "unknown", "Could not check security.txt",
                               type(exc).__name__, ""))  # fmt: skip
    return items


# --------------------------------------------------------------------------- mail transport
def _policy_fetch(cfg: Config, host: str, path: str) -> tuple[int, bytes]:
    status, _, body = _exchange("https", host, 443, path, cfg, limit=65_536)
    return status, body


def mail_policy_items(
    host: str,
    resolvers: list[str] | tuple[str, ...],
    timeout: float,
    fetch: Callable[[str, str], tuple[int, bytes]] | None,
    port: int = 53,
) -> list[AuditItem]:
    """MTA-STS (RFC 8461) and TLS reporting (RFC 8460). Nothing for names that take no mail."""
    name = host[4:] if host.startswith("www.") else host
    labels = name.split(".")
    parents = [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]

    def ask(qname: str, rtype: int) -> list[str] | None:
        for server in resolvers:
            try:
                answer = records.query(server, qname, rtype, timeout, port)
            except (OSError, ValueError):
                continue
            if answer.rcode in (0, 3):
                return answer.values
        return None

    def item(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> AuditItem:
        return AuditItem(ident, "mail", grade, title, detail, fix)

    def unknown() -> list[AuditItem]:
        return [
            item("mta-sts", "unknown", "Could not test MTA-STS"),
            item("tls-rpt", "unknown", "Could not test TLS-RPT"),
        ]

    domain = ""
    for parent in parents:
        exchangers = ask(parent, records.MX)
        if exchangers is None:
            return unknown()
        if exchangers:
            if any(value.split()[-1].strip(".") and len(value.split()) > 1 for value in exchangers):
                domain = parent
            break  # a "null MX" means the domain says it takes no mail
    if not domain:
        return []
    sts, rpt = ask(f"_mta-sts.{domain}", records.TXT), ask(f"_smtp._tls.{domain}", records.TXT)

    items = []
    if sts is None:
        items.append(item("mta-sts", "unknown", "Could not test MTA-STS"))
    elif not any(v.startswith("v=STSv1") for v in sts):
        items.append(item("mta-sts", "info", "No MTA-STS policy",
                          "Mail to this domain can be downgraded to plain text by an attacker.",
                          "Publish an MTA-STS policy (RFC 8461)."))  # fmt: skip
    else:
        items.append(_sts_policy_item(domain, fetch))

    if rpt is None:
        items.append(item("tls-rpt", "unknown", "Could not test TLS-RPT"))
    elif any(v.startswith("v=TLSRPTv1") for v in rpt):
        items.append(item("tls-rpt", "pass", "TLS reporting is set up"))
    else:
        items.append(item("tls-rpt", "info", "No TLS reporting", "You are not told when mail encryption fails."))
    return items


def _sts_policy_item(domain: str, fetch: Callable[[str, str], tuple[int, bytes]] | None) -> AuditItem:
    where = f"mta-sts.{domain}"
    fix = "Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a valid certificate."

    def item(grade: str, title: str, detail: str = "", advice: str = "") -> AuditItem:
        return AuditItem("mta-sts", "mail", grade, title, detail, advice)

    broken = "MTA-STS is announced but its policy cannot be used"
    try:
        if fetch is None:
            raise OSError("fetching is off")
        status, body = fetch(where, "/.well-known/mta-sts.txt")
    except ssl.SSLCertVerificationError:
        return item("warn", broken, f"The certificate of {where} does not verify.", fix)
    except socket.gaierror as exc:
        if classify_gaierror(exc) == "nxdomain":
            return item("warn", broken, f"{where} does not exist.", fix)
        return item("unknown", "Could not fetch the MTA-STS policy", "DNS lookup failed.")
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return item("unknown", "Could not fetch the MTA-STS policy", type(exc).__name__)
    if status == 429 or status >= 500:
        return item("unknown", "Could not fetch the MTA-STS policy", f"{where} answered HTTP {status}.")
    mode = _sts_mode(body) if status == 200 else None
    if mode is None:
        return item("warn", broken, f"{where} answered HTTP {status} without a valid policy.", fix)
    if mode == "enforce":
        return item("pass", "MTA-STS is enforced")
    return item("warn", "MTA-STS is not enforced", f"mode: {mode}", "Move the policy to mode: enforce.")


def _sts_mode(body: bytes) -> str | None:
    """The ``mode`` of a policy that meets RFC 8461, else ``None``: senders ignore an invalid one."""
    fields: dict[str, list[str]] = {}
    for line in body.decode("utf-8", "replace").splitlines():
        key, sep, value = line.partition(":")
        if sep:
            fields.setdefault(key.strip(), []).append(value.strip())
    mode = fields.get("mode", [""])[0]
    age = fields.get("max_age", [""])[0]
    valid = fields.get("version", [""])[0] == "STSv1" and age.isdigit() and mode in ("enforce", "testing", "none")
    return mode if valid and (mode == "none" or any(fields.get("mx", []))) else None


def _redirect_item(target: Target, cfg: Config) -> AuditItem:
    port = target.port if target.scheme == "http" and target.port else 80
    try:
        status, headers = _get("http", target.host, port, target.path, cfg)
    except ConnectionRefusedError:
        return AuditItem("https-redirect", "http", "pass", "Plain HTTP is not served", "", "")
    except (OSError, http.client.HTTPException) as exc:
        return AuditItem("https-redirect", "http", "unknown", "Could not test plain HTTP", type(exc).__name__, "")
    location = next((v for k, v in headers if k.lower() == "location"), "")
    if 300 <= status < 400 and location.lower().startswith("https://"):
        return AuditItem("https-redirect", "http", "pass", "HTTP redirects to HTTPS", "", "")
    return AuditItem("https-redirect", "http", "fail", "HTTP does not redirect to HTTPS",
                     f"Plain HTTP answers {status}.", "Redirect every HTTP request to HTTPS.")  # fmt: skip


def _page_items(target: Target, result: HttpResult, cfg: Config) -> list[AuditItem]:
    """Headers of the HTTPS page, or why they could not be graded."""

    def unknown(title: str, detail: str = "") -> list[AuditItem]:
        return [AuditItem("headers", "http", "unknown", title, detail, "")]

    if any(h.url.startswith("https://") for h in result.hops):
        url = urlsplit(result.final_url or "")
        if url.scheme != "https":
            return unknown("The secure page redirects to plain HTTP, so its headers were not graded")
        host, port, path = url.hostname or target.host, url.port or 443, url.path or "/"
    else:  # we were given, or fell back to, plain HTTP: try HTTPS before judging
        host, port, path = target.host, 443, target.path
    try:
        status, headers = _get("https", host, port, path, cfg)
    except ConnectionRefusedError:
        return [AuditItem("headers", "http", "fail", "The site is served without HTTPS", "",
                          "Install a certificate.")]  # fmt: skip
    except (OSError, ValueError, http.client.HTTPException) as exc:
        return unknown("Could not test HTTPS", type(exc).__name__)
    if status >= 400:
        return unknown("Headers were not graded", f"The page answered HTTP {status}, which may be an error page.")
    return header_items(headers) + _probe_items(host, port, path, cfg, status)


# --------------------------------------------------------------------------- DNS
def dns_items(host: str, resolvers: list[str] | tuple[str, ...], timeout: float, port: int = 53) -> list[AuditItem]:
    """DNSSEC, CAA, SPF and DMARC for ``host`` (parent domains are consulted where the standards do)."""
    name = host[4:] if host.startswith("www.") else host
    labels = name.split(".")
    parents = [".".join(labels[i:]) for i in range(max(1, len(labels) - 1))]

    def ask(qname: str, rtype: int) -> records.Answer | None:
        for server in resolvers:
            try:
                answer = records.query(server, qname, rtype, timeout, port)
            except (OSError, ValueError):
                continue
            if answer.rcode in (0, 3):
                return answer
        return None

    def first_with(prefix: str, rtype: int, keep: str) -> tuple[list[str] | None, str]:
        """Walk up the domain. ``None`` means a lookup failed, so nothing can be concluded."""
        for parent in parents:
            answer = ask(prefix + parent, rtype)
            if answer is None:
                return None, parent
            found = [v for v in answer.values if v.lower().startswith(keep)]
            if found:
                return found, parent
        return [], name

    def item(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> AuditItem:
        return AuditItem(ident, "dns", grade, title, detail, fix)

    items: list[AuditItem] = []
    address = ask(name, records.A)
    if address is None:
        items.append(item("dnssec", "unknown", "Could not test DNSSEC"))
    elif address.authenticated:
        items.append(item("dnssec", "pass", "DNSSEC validated"))
    else:
        signed, _ = first_with("", records.DS, "")
        if signed is None:
            items.append(item("dnssec", "unknown", "Could not test DNSSEC"))
        elif signed:
            items.append(item("dnssec", "unknown", "DNSSEC could not be checked",
                              "The domain is signed, but this resolver did not validate the answer."))  # fmt: skip
        else:
            items.append(item("dnssec", "warn", "DNSSEC is not enabled", "Answers for this name are not signed.",
                              "Enable DNSSEC at your DNS provider."))  # fmt: skip

    caa, _ = first_with("", records.CAA, "")
    if caa is None:
        items.append(item("caa", "unknown", "Could not test CAA"))
    elif caa:
        items.append(item("caa", "pass", "CAA restricts certificate issuers", _clip("; ".join(caa))))
    else:
        items.append(item("caa", "warn", "No CAA record", "Any certificate authority may issue for this domain.",
                          "Publish a CAA record."))  # fmt: skip

    mx = ask(name, records.MX)
    receives_mail = bool(mx and mx.values)
    absent = "warn" if receives_mail else "info"
    spf_answer = ask(name, records.TXT)
    spf = None if spf_answer is None else [v for v in spf_answer.values if v.lower().startswith("v=spf1")]
    if spf is None or mx is None:
        items.append(item("spf", "unknown", "Could not test SPF"))
    elif len(spf) > 1:
        items.append(item("spf", "fail", "More than one SPF record", "Receivers treat this as an error.",
                          "Keep exactly one."))  # fmt: skip
    elif not spf:
        items.append(item("spf", absent, "No SPF record", "Others can send mail in this name more easily.",
                          "Publish a v=spf1 record (v=spf1 -all if it sends no mail)."))  # fmt: skip
    elif spf[0].split()[-1].lower() in ("+all", "all"):
        items.append(item("spf", "fail", "SPF allows anyone to send", _clip(spf[0]), "End the record with -all."))
    elif spf[0].split()[-1].lower() == "?all":
        items.append(item("spf", "warn", "SPF is neutral", _clip(spf[0]), "End the record with -all or ~all."))
    else:
        items.append(item("spf", "pass", "SPF record present", _clip(spf[0])))

    dmarc, found_at = first_with("_dmarc.", records.TXT, "v=dmarc1")
    policy = ""
    if dmarc:
        pairs = [part.split("=", 1) for part in dmarc[0].lower().split(";") if "=" in part]
        tags = {key.strip(): value.strip() for key, value in pairs}
        # a subdomain covered by its parent's record follows sp=, when there is one
        policy = (tags.get("sp") if found_at != name else None) or tags.get("p", "none")
    if dmarc is None:
        items.append(item("dmarc", "unknown", "Could not test DMARC"))
    elif not dmarc:
        items.append(item("dmarc", absent, "No DMARC record", "Forged mail is not rejected.",
                          "Publish a _dmarc TXT record."))  # fmt: skip
    elif policy == "none":
        items.append(item("dmarc", "warn", "DMARC only monitors (policy none)", _clip(dmarc[0]),
                          "Move to p=quarantine or p=reject."))  # fmt: skip
    else:
        items.append(item("dmarc", "pass", "DMARC enforced", _clip(dmarc[0])))
    return items


# --------------------------------------------------------------------------- all together
def run_audit(target: Target, rep: TargetReport, cfg: Config) -> list[AuditItem]:
    items: list[AuditItem] = []

    def part(name: str, title: str, make: Callable[[], list[AuditItem]]) -> None:
        """One part failing must neither lose the others nor read as a pass."""
        try:
            items.extend(make())
        except Exception as exc:
            log.warning("the %s part of the audit of %s failed", name, target.raw, exc_info=True)
            items.append(AuditItem(f"error-{name}", name, "unknown", f"{title} could not be completed",
                                   type(exc).__name__, ""))  # fmt: skip

    tls_port = rep.service.port if rep.service and rep.service.tls else target.tls_port
    implicit = rep.service is None or bool(rep.service.tls and rep.service.encrypted)
    if (
        tls_port
        and implicit
        and not (rep.service and rep.service.protocol in ("smtp", "submission", "imap", "pop3", "ftp", "postgres"))
    ):
        part("tls", "The TLS checks", lambda: tls_items(target.host, tls_port, cfg.timeout, cfg.public_only))
    if target.service is None:
        if rep.http is not None and rep.http.ok:
            http_result = rep.http
            part("web", "The web checks", lambda: _page_items(target, http_result, cfg))
            if target.port is None or target.scheme == "http":
                part("redirect", "The HTTPS redirect check", lambda: [_redirect_item(target, cfg)])
        else:
            items.append(AuditItem("headers", "http", "unknown", "Headers were not graded",
                                   "The page could not be loaded.", ""))  # fmt: skip
    if not target.is_ip and not is_local_name(target.host):
        if cfg.dns_compare and cfg.resolvers:
            part("dns", "The DNS checks", lambda: dns_items(target.host, cfg.resolvers, cfg.timeout))
            fetch = functools.partial(_policy_fetch, cfg)
            part("mail", "The mail checks", lambda: mail_policy_items(target.host, cfg.resolvers, cfg.timeout, fetch))
        else:
            items += [
                AuditItem(
                    ident, "dns", "unknown", f"{ident.upper()} was not tested", "Public DNS lookups are turned off.", ""
                )
                for ident in ("dnssec", "caa", "spf", "dmarc")
            ]
    return items
