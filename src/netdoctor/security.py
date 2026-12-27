"""Security audit of a site you are responsible for, and a polite port check.

Every item is graded ``pass``, ``warn``, ``fail`` or ``unknown``. **Anything that could not be
tested is** ``unknown`` - never reported as a failure or as a pass. Nothing here exploits or
authenticates; only scan hosts you own or have permission to test.
"""

from __future__ import annotations

import http.client
import re
import socket
import ssl
import warnings
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

from . import records
from .checks.util import classify_exception, deadline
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
def _accepts(host: str, port: int, version: ssl.TLSVersion, timeout: float) -> bool | None:
    """True/False if the server accepted/refused ``version``; ``None`` if it could not be tested."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # only the protocol version is being tested; identity is checked elsewhere
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            if version < ssl.TLSVersion.TLSv1_2:
                ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            ctx.minimum_version = version
            ctx.maximum_version = version
        sock = socket.create_connection((host, port), timeout=timeout)
    except (OSError, ValueError):
        return None
    try:
        with sock, ctx.wrap_socket(sock, server_hostname=host):
            return True
    except ssl.SSLError as exc:
        # our own library being unable to offer this version says nothing about the server
        local = str(getattr(exc, "reason", "") or "")
        return None if local in ("NO_PROTOCOLS_AVAILABLE", "NO_CIPHERS_AVAILABLE") else False
    except ConnectionError:
        return False
    except OSError:
        return None


def tls_items(host: str, port: int, timeout: float) -> list[AuditItem]:
    v = ssl.TLSVersion
    got = {ver: _accepts(host, port, ver, timeout) for ver in (v.TLSv1, v.TLSv1_1, v.TLSv1_2, v.TLSv1_3)}
    reachable = any(got[x] for x in got)
    items = []
    old = [name for name, ver in (("TLS 1.0", v.TLSv1), ("TLS 1.1", v.TLSv1_1)) if got[ver]]
    if old:
        items.append(AuditItem("old-tls", "tls", "fail", f"Old {' and '.join(old)} accepted",
                               "These versions are deprecated (RFC 8996).", "Disable them on the server."))  # fmt: skip
    elif reachable and got[v.TLSv1] is False and got[v.TLSv1_1] is False:
        items.append(AuditItem("old-tls", "tls", "pass", "TLS 1.0 and 1.1 are refused", "", ""))
    else:
        items.append(AuditItem("old-tls", "tls", "unknown", "Could not test TLS 1.0/1.1",
                               "This computer cannot offer them, or the server was unreachable.", ""))  # fmt: skip
    for ident, ver, label, missing in (
        ("tls1.2", v.TLSv1_2, "TLS 1.2", "pass"),
        ("tls1.3", v.TLSv1_3, "TLS 1.3", "warn"),
    ):
        if got[ver]:
            items.append(AuditItem(ident, "tls", "pass", f"{label} supported", "", ""))
        elif got[ver] is False and reachable:
            fix = "Enable TLS 1.3 on the server." if missing == "warn" else ""
            items.append(AuditItem(ident, "tls", missing, f"{label} not supported", "", fix))
        else:
            items.append(AuditItem(ident, "tls", "unknown", f"Could not test {label}", "", ""))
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
    seconds = int(age.group(1)) if age else 0
    fix = "Send Strict-Transport-Security: max-age=31536000"
    if not seconds:
        add("hsts", "fail", "HSTS is not enabled", "Visitors can be downgraded to unencrypted HTTP.", fix)
    elif seconds < HSTS_MIN_AGE:
        add("hsts", "warn", "HSTS lifetime is short", f"max-age is {seconds} seconds.", fix)
    else:
        add("hsts", "pass", "HSTS enabled")

    csp = first.get("content-security-policy", "")
    add("csp", "pass" if csp else "warn", "Content-Security-Policy set" if csp else "No Content-Security-Policy",
        "" if csp else "Limits the damage of injected scripts.", "" if csp else "Define a policy.")  # fmt: skip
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
        name = cookie.split("=", 1)[0].strip()[:60]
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
        ", ".join(leaks)[:120], "Hide version numbers." if leaks else "")  # fmt: skip
    return items


def _get(scheme: str, host: str, port: int, path: str, cfg: Config) -> tuple[int, list[tuple[str, str]]]:
    if scheme == "https":
        ctx = ssl.create_default_context(cafile=cfg.ca_bundle)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        conn: http.client.HTTPConnection = http.client.HTTPSConnection(host, port, timeout=cfg.timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port, timeout=cfg.timeout)
    try:
        conn.connect()
        with deadline(conn.sock, cfg.timeout * 2):
            conn.request("GET", path, headers={"User-Agent": "netdoctor-audit", "Connection": "close"})
            resp = conn.getresponse()
            return resp.status, resp.getheaders()
    finally:
        conn.close()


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
    return header_items(headers)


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
        items.append(item("caa", "pass", "CAA restricts certificate issuers", "; ".join(caa)[:200]))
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
        items.append(item("spf", "fail", "SPF allows anyone to send", spf[0][:200], "End the record with -all."))
    elif spf[0].split()[-1].lower() == "?all":
        items.append(item("spf", "warn", "SPF is neutral", spf[0][:200], "End the record with -all or ~all."))
    else:
        items.append(item("spf", "pass", "SPF record present", spf[0][:200]))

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
        items.append(item("dmarc", "warn", "DMARC only monitors (policy none)", dmarc[0][:200],
                          "Move to p=quarantine or p=reject."))  # fmt: skip
    else:
        items.append(item("dmarc", "pass", "DMARC enforced", dmarc[0][:200]))
    return items


# --------------------------------------------------------------------------- all together
def run_audit(target: Target, rep: TargetReport, cfg: Config) -> list[AuditItem]:
    items: list[AuditItem] = []
    tls_port = rep.service.port if rep.service and rep.service.tls else target.tls_port
    implicit = rep.service is None or bool(rep.service.tls and rep.service.encrypted)
    if (
        tls_port
        and implicit
        and not (rep.service and rep.service.protocol in ("smtp", "submission", "imap", "pop3", "ftp", "postgres"))
    ):
        items += tls_items(target.host, tls_port, cfg.timeout)
    if target.service is None and rep.http is not None and rep.http.ok:
        items += _page_items(target, rep.http, cfg)
        if target.port is None or target.scheme == "http":
            items.append(_redirect_item(target, cfg))
    if not target.is_ip and not is_local_name(target.host):
        if cfg.dns_compare and cfg.resolvers:
            items += dns_items(target.host, cfg.resolvers, cfg.timeout)
        else:
            items += [
                AuditItem(
                    ident, "dns", "unknown", f"{ident.upper()} was not tested", "Public DNS lookups are turned off.", ""
                )
                for ident in ("dnssec", "caa", "spf", "dmarc")
            ]
    return items
