"""Root-cause analysis: turn raw check results into ranked, actionable findings.

Design rules
------------
* Report the *root cause*, suppress downstream noise (a TCP timeout explains the HTTP
  timeout; an expired certificate explains the failed HTTPS request).
* Be honest about uncertainty. Anything that could have an innocent explanation (CDN
  geo-DNS, bot protection, blocked ICMP) is worded as a possibility, never a verdict.
"""

from __future__ import annotations

import calendar
import ipaddress
import time

from . import protocols
from .checks.util import CERT_ERROR_KINDS
from .config import Config
from .models import DnsResult, Finding, Severity, Status, TargetReport, TcpResult, TlsResult

CRIT, WARN, INFO, OK = Severity.CRITICAL, Severity.WARNING, Severity.INFO, Severity.OK


def analyze(rep: TargetReport, cfg: Config, *, is_ip: bool = False) -> None:
    """Populate ``rep.findings``, ``rep.status`` and ``rep.summary`` in place."""
    findings: list[Finding] = []
    if not _dns(rep, cfg, findings, is_ip):
        _finish(rep, findings)
        return
    over_udp = rep.service is not None and rep.service.transport == "udp"
    tcp_dead = False if over_udp else _tcp(rep, cfg, findings)
    if not tcp_dead:
        if rep.service:
            _service(rep, cfg, findings)
        else:
            _tls(rep.tls, rep, cfg, findings)
            _http(rep, cfg, findings)
    _icmp(rep, cfg, findings, tcp_ok=bool(rep.tcp) and not tcp_dead)
    _finish(rep, findings)


# --------------------------------------------------------------------------- DNS
def _split(addresses: set[str]) -> tuple[set[str], set[str]]:
    return {a for a in addresses if ":" not in a}, {a for a in addresses if ":" in a}


def _disjoint(a: set[str], b: set[str]) -> bool:
    """True if, in at least one IP family, both sides answered but share no address."""
    a4, a6 = _split(a)
    b4, b6 = _split(b)
    return bool((a4 and b4 and a4.isdisjoint(b4)) or (a6 and b6 and a6.isdisjoint(b6)))


def _fmt_set(addresses: set[str]) -> str:
    return ", ".join(sorted(addresses))


def dns_disagrees(dns: DnsResult) -> bool:
    """True if resolvers gave answers with no address in common (worth verifying)."""
    if not dns.ok or dns.skipped:
        return False
    public = [r for r in dns.public if r.ok]
    udp = {a for r in public if r.transport == "udp" for a in r.addresses}
    doh = {a for r in public if r.transport == "doh" for a in r.addresses}
    system = set(dns.addresses)
    return bool((doh and _disjoint(system | udp, doh)) or _disjoint(system, udp | doh))


def _not_global(address: str) -> bool:
    return not ipaddress.ip_address(address).is_global


def _is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return True


def _compare_answers(dns: DnsResult, host: str, udp: set[str], doh: set[str], out: list[Finding]) -> None:
    system = set(dns.addresses)
    encrypted_differs = bool(doh and _disjoint(system | udp, doh))
    if not encrypted_differs and not _disjoint(system, udp | doh):
        return
    plain = system | udp if encrypted_differs else system
    other = doh if encrypted_differs else udp | doh
    good_elsewhere = any(dns.verified.get(a) == "valid" for a in other)
    none_good = not any(dns.verified.get(a) == "valid" for a in plain)
    wrong = {"invalid", "unreachable"} if good_elsewhere and none_good else {"invalid"}
    bad = sorted(a for a in plain if dns.verified.get(a) in wrong)
    checked_plain = [dns.verified[a] for a in plain if a in dns.verified]

    if bad and good_elsewhere:
        out.append(
            Finding(
                WARN,
                "DNS_TAMPERING_SUSPECTED",
                f"Your DNS sends '{host}' to {', '.join(bad)}, which cannot prove it is that site; "
                "another resolver's address can.",
                "Strong sign of DNS tampering or a block page. Switch to encrypted DNS or another resolver.",
                "high" if any(dns.verified[a] == "invalid" for a in bad) else "medium",
            )
        )
    elif not bad and checked_plain and all(v == "valid" for v in checked_plain):
        out.append(
            Finding(
                INFO,
                "DNS_MISMATCH",
                "Resolvers returned different addresses, but the ones you were given hold a valid "
                f"certificate for '{host}'.",
                "Normal for large sites served from many places (CDNs).",
            )
        )
    elif bad:  # no address anywhere has a valid certificate: the site's problem, reported by the TLS check
        out.append(Finding(INFO, "DNS_MISMATCH", f"Resolvers returned different addresses for '{host}'.", None, "low"))
    elif encrypted_differs:
        private = any(_not_global(a) for a in plain) and not any(_not_global(a) for a in other)
        out.append(
            Finding(
                WARN,
                "DNS_TAMPERING_SUSPECTED",
                f"Plain DNS answered {_fmt_set(plain)} but encrypted DNS (DoH) answered {_fmt_set(other)}.",
                "Plain port-53 DNS may be tampered with or intercepted on your network. CDNs and "
                "geo-aware DNS can cause this too, so confirm from a different network.",
                "medium" if private else "low",
            )
        )
    else:
        out.append(
            Finding(
                INFO,
                "DNS_MISMATCH",
                f"System resolver answered {_fmt_set(system)} while public resolvers answered {_fmt_set(other)}.",
                "Common with CDNs and geo-aware DNS. If the site is also unreachable, this may indicate DNS tampering.",
                "low",
            )
        )


def _dns(rep: TargetReport, cfg: Config, out: list[Finding], is_ip: bool) -> bool:
    dns = rep.dns
    if dns is None:  # internal invariant: analysis only runs after the DNS check
        raise RuntimeError("analysis requires a DNS result")
    public_ok = [r for r in dns.public if r.ok]
    public_names = ", ".join(r.server for r in public_ok)

    if not dns.ok:
        kind = dns.error_kind
        if kind == "nxdomain" and public_ok:
            out.append(
                Finding(
                    CRIT,
                    "DNS_BLOCKED_LOCALLY",
                    f"Your system resolver says '{rep.host}' does not exist, but public resolvers "
                    f"({public_names}) return addresses for it.",
                    "Likely DNS-level blocking or a faulty local/ISP resolver. Try switching your "
                    "DNS server (e.g. 1.1.1.1 or 8.8.8.8) or using DNS-over-HTTPS.",
                )
            )
        elif kind == "nxdomain" and any(r.error_kind == "nodata" for r in dns.public):
            out.append(
                Finding(
                    CRIT,
                    "DNS_FAILED",
                    f"The name '{rep.host}' exists but has no IP address.",
                    "It may only be used for mail or other records. Check that this is the right name.",
                )
            )
        elif kind == "nxdomain":
            out.append(
                Finding(
                    CRIT,
                    "DNS_NXDOMAIN",
                    f"The domain '{rep.host}' does not exist.",
                    "Check for typos; the domain may be unregistered or expired.",
                )
            )
        elif kind in ("temporary", "timeout"):
            msg = "The system DNS resolver did not answer."
            hint = "Check your network connection and DNS server settings."
            if public_ok:
                msg += f" Public resolvers ({public_names}) work, so the problem is your local resolver."
                hint = "Switch DNS servers or restart your router/resolver."
            out.append(Finding(CRIT, "DNS_UNAVAILABLE", msg, hint))
        else:
            out.append(Finding(CRIT, "DNS_FAILED", f"DNS resolution failed: {dns.error}", None))
        return False

    if not is_ip and rep.host != "localhost" and not rep.host.endswith((".localhost", ".localdomain")):
        for addr in dns.addresses:
            ip = ipaddress.ip_address(addr)
            if ip.is_loopback or ip.is_unspecified or ip.is_link_local:
                elsewhere = {a for r in public_ok for a in r.addresses}
                if addr in elsewhere:  # public resolvers agree: the name's owner chose this address
                    out.append(Finding(INFO, "DNS_PRIVATE", f"'{rep.host}' points to {addr} for everyone."))
                    break
                disputed = any(not _not_global(a) for a in elsewhere)
                out.append(
                    Finding(
                        WARN,
                        "DNS_SINKHOLE",
                        f"'{rep.host}' resolves to {addr}, a non-routable address.",
                        "This is a classic DNS-blocking signature (sinkholing) unless the name is intentionally local.",
                        "high" if disputed else "medium",
                    )
                )
                break
            if ip.is_private:
                out.append(
                    Finding(
                        INFO,
                        "DNS_PRIVATE",
                        f"'{rep.host}' resolves to private address {addr}.",
                        "Expected for internal/VPN hosts; unexpected for public sites.",
                    )
                )
                break

        udp = {a for r in public_ok if r.transport == "udp" for a in r.addresses}
        doh = {a for r in public_ok if r.transport == "doh" for a in r.addresses}
        _compare_answers(dns, rep.host, udp, doh, out)

    if dns.latency_ms is not None and dns.latency_ms > cfg.dns_warn_ms and not dns.skipped:
        out.append(
            Finding(
                WARN,
                "DNS_SLOW",
                f"DNS lookup took {dns.latency_ms:.0f} ms.",
                "A slow resolver delays every first connection. Consider a faster DNS provider.",
            )
        )
    return True


# --------------------------------------------------------------------------- TCP
_TCP_KIND_TEXT = {
    "refused": ("was actively refused", "Nothing is listening there, or a firewall is rejecting connections."),
    "timeout": ("timed out", "Packets are being dropped: the server is down, or a firewall/ISP is filtering."),
    "unreachable": ("had no route", "A network or routing problem exists between you and the server."),
    "reset": ("was reset", "A middlebox or the server is terminating connections."),
}


def _tcp(rep: TargetReport, cfg: Config, out: list[Finding]) -> bool:
    """Return True when no endpoint was reachable (downstream checks are suppressed)."""
    # endpoints in a family this machine cannot route say nothing about the server
    unroutable = {f for f, has in (("ipv4", rep.local_ipv4), ("ipv6", rep.local_ipv6)) if has is False}
    skipped = [r for r in rep.tcp if not r.ok and r.family in unroutable and _is_public(r.address)]
    results = [r for r in rep.tcp if r not in skipped]
    missing = ", ".join(sorted({r.family.replace("ipv", "IPv") for r in skipped}))

    if skipped and not results:
        out.append(
            Finding(
                CRIT,
                "LOCAL_NO_IPV6",
                f"'{rep.host}' is only reachable over {missing}, which your network does not have.",
                "Ask your internet provider about it, or use a network or VPN that supports it.",
            )
        )
        return True
    if skipped:
        out.append(
            Finding(
                INFO,
                "LOCAL_NO_IPV6",
                f"Your network has no {missing}, so the site's {missing} addresses were not tested.",
                "This is a property of your connection, not a fault of the site.",
            )
        )

    by_port: dict[int, list[TcpResult]] = {}
    for r in results:
        by_port.setdefault(r.port, []).append(r)
    ok_ports = [p for p, rs in by_port.items() if any(r.ok for r in rs)]

    if not ok_ports:
        first = results[0] if results else None
        verb, hint = _TCP_KIND_TEXT.get(
            (first.error_kind if first else None) or "", ("failed", "The server may be down or blocked.")
        )
        ports = ", ".join(str(p) for p in by_port) or "?"
        out.append(
            Finding(
                CRIT,
                "TCP_UNREACHABLE",
                f"Cannot open a TCP connection to {rep.host} (port {ports}); the attempt {verb}.",
                hint,
            )
        )
        return True

    for port, rs in by_port.items():
        if port in ok_ports:
            _partial_outage(port, rs, out)
        elif port == 443:
            out.append(
                Finding(
                    WARN,
                    "TCP_443_UNREACHABLE",
                    "Port 443 (HTTPS) is unreachable although another port answers.",
                    "The site may not offer HTTPS, or HTTPS is being filtered.",
                )
            )
        else:
            out.append(Finding(INFO, "TCP_PORT_CLOSED", f"Port {port} is not reachable (other ports are)."))

    for r in (x for x in by_port[ok_ports[0]] if x.ok):
        _link_quality(r, cfg, out)
    return False


def _partial_outage(port: int, rs: list[TcpResult], out: list[Finding]) -> None:
    for family in dict.fromkeys(r.family for r in rs):
        same = [r for r in rs if r.family == family]
        dead = [r for r in same if not r.ok]
        if not dead:
            continue
        name = family.replace("ipv", "IPv")
        if len(dead) == len(same):
            out.append(
                Finding(
                    WARN,
                    "IP_FAMILY_BROKEN",
                    f"{name} ({dead[0].address}) is unreachable on port {port}, but the other IP family works.",
                    "Browsers may stall before falling back. Fix or disable the broken IP family.",
                )
            )
        else:
            out.append(
                Finding(
                    WARN,
                    "SOME_ADDRESSES_DOWN",
                    f"{len(dead)} of {len(same)} {name} addresses are unreachable on port {port}: "
                    f"{', '.join(r.address for r in dead)}.",
                    "Some visitors will see random failures. The site owner should fix or remove these servers.",
                )
            )


def _link_quality(r: TcpResult, cfg: Config, out: list[Finding]) -> None:
    label = f"{r.address}:{r.port}"
    failed = r.attempts - r.successes
    if r.loss_pct >= 50:
        out.append(
            Finding(
                CRIT,
                "TCP_HEAVY_LOSS",
                f"{r.loss_pct:.0f}% of connection attempts to {label} failed.",
                "Severe packet loss or an overloaded server; the connection is barely usable.",
            )
        )
    elif r.retransmits:
        out.append(
            Finding(
                WARN,
                "TCP_PACKET_LOSS",
                f"{failed + r.retransmits} of {r.attempts} connection attempts to {label} lost packets "
                f"({failed} failed, {r.retransmits} only worked after a resend).",
                "Intermittent loss causes retries and stalls. Check Wi-Fi/ISP quality.",
                "high" if failed + r.retransmits >= 2 else "medium",
            )
        )
    elif r.loss_pct > 0:
        out.append(
            Finding(
                WARN,
                "TCP_PACKET_LOSS",
                f"{r.loss_pct:.0f}% of connection attempts to {label} failed ({r.successes}/{r.attempts} succeeded).",
                "Intermittent loss causes retries and stalls. Check Wi-Fi/ISP quality.",
                "high" if failed >= 2 else "medium",
            )
        )
    if r.avg_ms is not None and r.avg_ms > cfg.latency_warn_ms:
        out.append(
            Finding(
                WARN,
                "HIGH_LATENCY",
                f"Connection latency to {label} is high ({r.avg_ms:.0f} ms average).",
                "Expect sluggish browsing. Distance, congestion or a poor route may be the cause.",
            )
        )
    if r.jitter_ms is not None and r.jitter_ms > cfg.jitter_warn_ms:
        out.append(
            Finding(
                WARN,
                "HIGH_JITTER",
                f"Latency to {label} is unstable (jitter {r.jitter_ms:.0f} ms).",
                "Calls and games suffer most. Look for congestion or a flaky Wi-Fi link.",
            )
        )


# --------------------------------------------------------------------------- TLS
def _expiry_window(tls: TlsResult, cfg: Config) -> float:
    """Days before expiry that count as "soon": never more than a quarter of the certificate's life."""
    window = float(cfg.cert_expiry_warn_days)
    if not tls.not_before or not tls.not_after:
        return window
    try:
        start, end = (
            calendar.timegm(time.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")) for stamp in (tls.not_before, tls.not_after)
        )
    except ValueError:
        return window
    return min(window, (end - start) / 86400 / 4)


def _became_private() -> Finding:
    return Finding(
        WARN,
        "ADDRESS_BECAME_PRIVATE",
        "The name started pointing at a private address during the test, so part of it was not run.",
        "This can be an attempt to reach internal services (DNS rebinding).",
    )


def _left_scope(redirected: bool) -> Finding:
    if redirected:
        return Finding(
            WARN,
            "REDIRECT_OUT_OF_SCOPE",
            "The site redirects to a host outside your scope, which was not followed.",
            "If you are allowed to test it, add it to the scope file.",
        )
    return Finding(
        WARN,
        "ADDRESS_OUT_OF_SCOPE",
        "The name moved to an address outside your scope during the test, so part of it was not run.",
        "Check what the name points at, and your scope file.",
    )


def _not_followed() -> Finding:
    return Finding(
        WARN,
        "REDIRECT_NOT_FOLLOWED",
        "The site redirects to another host, which was not followed because third-party contact is off.",
        "To test it, give that host as a target of its own.",
    )


def _tls(tls: TlsResult | None, rep: TargetReport, cfg: Config, out: list[Finding]) -> None:
    if tls is None:
        return
    if not tls.ok and rep.http and rep.http.fell_back_from_https:
        return  # reported once, as HTTPS_UNAVAILABLE
    if tls.ok:
        if tls.days_to_expiry is not None and tls.days_to_expiry <= _expiry_window(tls, cfg):
            out.append(
                Finding(
                    WARN,
                    "TLS_EXPIRING_SOON",
                    f"The certificate expires in {tls.days_to_expiry:.0f} day(s) ({tls.not_after}).",
                    "The site owner must renew it before browsers start rejecting the site.",
                )
            )
        return
    kind = tls.error_kind
    if kind == "blocked":
        out.append(_became_private())
        return
    if kind == "out_of_scope":
        out.append(_left_scope(redirected=False))
        return
    table = {
        "cert_expired": (
            CRIT,
            "TLS_CERT_EXPIRED",
            "The server's certificate has expired.",
            "Browsers will block the site. The owner must renew it (also check that your system clock is correct).",
        ),
        "cert_not_yet_valid": (
            CRIT,
            "TLS_CERT_NOT_YET_VALID",
            "The certificate is not valid yet.",
            "Check that your system clock and date are correct.",
        ),
        "hostname_mismatch": (
            CRIT,
            "TLS_HOSTNAME_MISMATCH",
            f"The certificate is not valid for '{rep.host}'.",
            "Misconfigured server, or you are being redirected/intercepted.",
        ),
        "self_signed": (
            CRIT,
            "TLS_SELF_SIGNED",
            "The server presents a self-signed certificate.",
            "Browsers will warn or block. Expected only for internal/dev hosts.",
        ),
        "untrusted_issuer": (
            CRIT,
            "TLS_UNTRUSTED_ISSUER",
            "The certificate was issued by an authority this computer does not know.",
            "Either the server does not send its intermediate certificate, or something on your network (antivirus, "
            "company proxy) is inspecting TLS, or your certificate store is out of date.",
        ),
        "cert_invalid": (CRIT, "TLS_CERT_INVALID", f"Certificate verification failed: {tls.error}", None),
    }
    if kind in table:
        sev, code, msg, hint = table[kind]
        out.append(Finding(sev, code, msg, hint))
    elif kind in ("reset", "timeout"):
        out.append(
            Finding(
                WARN if rep.http and rep.http.ok else CRIT,
                "TLS_INTERFERENCE",
                f"TCP connects fine but the TLS handshake {'was reset' if kind == 'reset' else 'timed out'}.",
                "Possible SNI-based filtering, a firewall or an overloaded server. Compare from another network.",
            )
        )
    else:
        out.append(
            Finding(
                WARN if rep.http and rep.http.ok else CRIT,
                "TLS_HANDSHAKE_FAILED",
                f"TLS handshake failed: {tls.error}",
                "Possible protocol/cipher incompatibility (TLS 1.2+ is required) or server misconfiguration.",
            )
        )


# --------------------------------------------------------------------------- other protocols
CLOCK_WARN_S = 5.0


def _service(rep: TargetReport, cfg: Config, out: list[Finding]) -> None:
    svc = rep.service
    if svc is None:
        return
    where = f"{rep.host} port {svc.port}"
    name = svc.protocol.upper()

    if svc.tls is not None:
        found: list[Finding] = []
        _tls(svc.tls, rep, cfg, found)
        known = protocols.get(svc.protocol) if protocols.known(svc.protocol) else None
        # STARTTLS: many clients do not verify the certificate. On TLS-only protocols they do.
        opportunistic = not (known and known.implicit_tls) and svc.encrypted is not True
        for f in found:
            if opportunistic and f.severity is CRIT:
                f.severity = WARN
        out.extend(found)
        if found and not svc.tls.ok:
            return

    if not svc.ok:
        kind = svc.error_kind or "error"
        if svc.transport == "udp" and kind == "timeout":
            out.append(
                Finding(
                    CRIT,
                    "SERVICE_NO_REPLY",
                    f"No {name} reply from {where}.",
                    "UDP gives no confirmation, so the server may be down or a firewall may drop the packets.",
                    "low",
                )
            )
        elif kind == "refused" or kind == "connect_refused":
            out.append(Finding(CRIT, "SERVICE_REFUSED", f"Nothing is listening for {name} on {where}."))
        elif kind == "wrong_protocol":
            out.append(
                Finding(
                    CRIT,
                    "SERVICE_WRONG_PROTOCOL",
                    f"Something answers on {where}, but it is not {name}.",
                    f"Check the port number. Detail: {svc.error}",
                )
            )
        elif kind == "server_error":
            out.append(Finding(CRIT, "SERVICE_ERROR", f"The {name} server on {where} refused: {svc.error}"))
        else:
            out.append(
                Finding(
                    CRIT,
                    "SERVICE_NO_RESPONSE",
                    f"{where} accepts connections but the {name} service does not respond ({kind}).",
                    "The service is probably hung or overloaded, or a firewall is interfering.",
                    "medium",
                )
            )
        return

    if svc.encrypted is False:
        out.append(
            Finding(
                INFO if svc.protocol in ("smtp", "postgres") else WARN,
                "SERVICE_NO_ENCRYPTION",
                f"The {name} server does not offer encryption.",
                "Passwords and data would cross the network in clear text. Enable TLS on the server.",
            )
        )
    offset = svc.details.get("clock_offset_s")
    if offset is not None and abs(float(offset)) > CLOCK_WARN_S:
        out.append(
            Finding(
                WARN,
                "CLOCK_SKEW",
                f"Your computer's clock and this time server differ by {abs(float(offset)):.0f} seconds.",
                "One of the two is wrong. Run --check-internet, which compares your clock with public time servers.",
            )
        )


# --------------------------------------------------------------------------- HTTP
_HTTP_CERT = {
    "cert_expired": ("TLS_CERT_EXPIRED", "has expired"),
    "cert_not_yet_valid": ("TLS_CERT_NOT_YET_VALID", "is not valid yet"),
    "hostname_mismatch": ("TLS_HOSTNAME_MISMATCH", "is for a different name"),
    "self_signed": ("TLS_SELF_SIGNED", "is self-signed"),
    "untrusted_issuer": ("TLS_UNTRUSTED_ISSUER", "comes from an unknown authority"),
}


def _http(rep: TargetReport, cfg: Config, out: list[Finding]) -> None:
    http = rep.http
    if http is None:
        return
    if http.fell_back_from_https:
        out.append(
            Finding(
                WARN,
                "HTTPS_UNAVAILABLE",
                f"HTTPS failed ({http.https_error_kind}) but plain HTTP works.",
                "Traffic would be unencrypted; the site may lack HTTPS or HTTPS is being blocked.",
            )
        )

    if not http.ok:
        redirected = bool(http.hops)
        if http.error_kind == "third_party":
            out.append(_not_followed())
            return
        if http.error_kind == "out_of_scope":
            if not any(f.code.endswith("_OUT_OF_SCOPE") for f in out):
                out.append(_left_scope(redirected))
            return
        if http.error_kind == "blocked" and not redirected:  # the name moved; nothing redirected us
            if not any(f.code == "ADDRESS_BECAME_PRIVATE" for f in out):
                out.append(_became_private())
            return
        if http.error_kind == "blocked":
            out.append(
                Finding(
                    WARN,
                    "HTTP_PRIVATE_REDIRECT",
                    "The site redirects to a private or local address, which was not followed.",
                    "A public site should not send visitors into a private network. Check the redirect.",
                )
            )
            return
        if not redirected and rep.tls and not rep.tls.ok and http.error_kind == rep.tls.error_kind:
            return  # the same server, already explained by the TLS finding
        if http.error_kind in CERT_ERROR_KINDS:
            where = http.final_url or "the page"
            code, problem = _HTTP_CERT.get(http.error_kind, ("TLS_CERT_INVALID", "cannot be verified"))
            how = "The page redirects to" if redirected else "The page is at"
            out.append(
                Finding(
                    CRIT,
                    code,
                    f"{how} {where}, and that server's certificate {problem}.",
                    "Browsers will block it. The site owner must fix the certificate.",
                )
            )
            return
        explain = {
            "timeout": "The server accepts connections but never answers (overloaded, hung, or tar-pitting).",
            "reset": "The connection was reset after it was established.",
            "redirect_loop": "The site redirects in a loop.",
            "too_many_redirects": "The site redirects too many times.",
        }.get(http.error_kind or "", f"The HTTP request failed: {http.error}")
        out.append(
            Finding(CRIT, "HTTP_FAILED", explain, "Retry later; if it persists the server or a middlebox is at fault.")
        )
        return

    s = http.status or 0
    if s == 451:
        out.append(
            Finding(
                CRIT,
                "HTTP_LEGAL_BLOCK",
                "HTTP 451: unavailable for legal reasons.",
                "This is deliberate blocking (court order or government request).",
            )
        )
    elif s == 403:
        out.append(
            Finding(
                WARN,
                "HTTP_FORBIDDEN",
                "HTTP 403: the server refused the request.",
                "Could be geo-blocking, IP reputation, or bot protection (this probe is not a browser). If it works in your browser, it is likely bot protection.",
            )
        )
    elif s == 429:
        out.append(
            Finding(WARN, "HTTP_RATE_LIMITED", "HTTP 429: you are being rate limited.", "Wait a while before retrying.")
        )
    elif s == 401:
        out.append(Finding(INFO, "HTTP_AUTH_REQUIRED", "HTTP 401: the page requires authentication."))
    elif s == 404:
        out.append(
            Finding(
                WARN,
                "HTTP_NOT_FOUND",
                "HTTP 404: the page was not found.",
                "The server is up, but this path does not exist.",
            )
        )
    elif s >= 500:
        out.append(
            Finding(
                CRIT,
                "HTTP_SERVER_ERROR",
                f"HTTP {s} {http.reason}: the server is reachable but failing.",
                "The problem is on the server side, not your network.",
            )
        )
    elif s >= 400:
        out.append(Finding(WARN, "HTTP_CLIENT_ERROR", f"HTTP {s} {http.reason}: the server rejected the request."))
    elif 300 <= s < 400:
        out.append(Finding(INFO, "HTTP_REDIRECT_UNFOLLOWED", f"HTTP {s}: redirect without a usable Location header."))

    if len(http.hops) > 1 and s < 400:
        out.append(Finding(INFO, "HTTP_REDIRECTED", f"Followed {len(http.hops) - 1} redirect(s) to {http.final_url}."))
    if any(a.url.startswith("https://") and b.url.startswith("http://") for a, b in zip(http.hops, http.hops[1:])):
        out.append(
            Finding(
                WARN,
                "HTTP_INSECURE_REDIRECT",
                "A secure https:// page redirects to unencrypted http://.",
                "Anyone on the network path can read or change what follows. The site owner should redirect to https.",
            )
        )
    slowest = max([h.ttfb_ms for h in http.hops] + [http.ttfb_ms or 0.0])
    if slowest > cfg.ttfb_warn_ms:
        out.append(
            Finding(
                WARN,
                "SLOW_RESPONSE",
                f"The server took {slowest:.0f} ms to start responding.",
                "A slow server (not your network) is the likely cause if TCP latency is low.",
            )
        )


# --------------------------------------------------------------------------- ICMP
def _icmp(rep: TargetReport, cfg: Config, out: list[Finding], *, tcp_ok: bool) -> None:
    icmp = rep.icmp
    if icmp is None or not icmp.available:
        return
    if not icmp.ok:
        if tcp_ok:
            out.append(
                Finding(
                    INFO,
                    "ICMP_BLOCKED",
                    "Ping got no reply, but TCP works.",
                    "Many servers and networks drop ICMP; this is usually harmless.",
                )
            )
        return
    if icmp.loss_pct and icmp.loss_pct > 0:
        clean = tcp_ok and not any(r.ok and (r.loss_pct > 0 or r.retransmits) for r in rep.tcp)
        out.append(
            Finding(
                INFO if clean else WARN,
                "ICMP_PACKET_LOSS",
                f"Ping shows {icmp.loss_pct:.0f}% packet loss.",
                "Real connections lost nothing, so this is probably the server limiting pings."
                if clean
                else "Genuine path loss is likely; check your link and ISP.",
                "low" if clean else "high",
            )
        )


# --------------------------------------------------------------------------- verdict
def _finish(rep: TargetReport, findings: list[Finding]) -> None:
    findings.sort(key=lambda f: -int(f.severity))
    worst = max((f.severity for f in findings), default=OK)
    if worst >= CRIT:
        rep.status = Status.FAILING
    elif worst == WARN:
        rep.status = Status.DEGRADED
    else:
        rep.status = Status.HEALTHY
    if worst < WARN:
        findings.append(Finding(OK, "ALL_CLEAR", "No problems detected."))
    top = next((f for f in findings if f.severity >= WARN), None)
    rep.summary = top.message if top else "No problems detected."
    rep.findings = findings
