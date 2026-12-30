"""'Is my internet OK?' - checks about this computer and its connection, for anyone."""

from __future__ import annotations

import http.client
import os
import socket
from dataclasses import replace
from functools import partial
from urllib.parse import urlsplit

from . import netenv, protocols
from .checks.tcp import probe
from .checks.util import classify_gaierror, deadline, run_with_timeout
from .config import Config, split_endpoint
from .models import AuditItem, ConnectionReport, Culprit, Verdict

DEFAULT_NAMES = ("example.com", "cloudflare.com")
DEFAULT_CAPTIVE_URL = "http://connectivitycheck.gstatic.com/generate_204"
DEFAULT_TIME_SERVER = "pool.ntp.org"


def _item(ident: str, grade: str, title: str, detail: str = "", fix: str = "") -> AuditItem:
    return AuditItem(ident, "connection", grade, title, detail, fix)


def _internet(cfg: Config) -> AuditItem:
    if not cfg.reference:
        return _item("internet", "unknown", "Internet reachability was not tested", "Reference sites are disabled.")
    results = [probe(*split_endpoint(e), min(cfg.samples, 3), cfg.timeout) for e in cfg.reference]
    working = [r for r in results if r.ok]
    if not working:
        return _item("internet", "fail", "The internet cannot be reached", results[0].error or "",
                     "Check Wi-Fi or cable, restart the router, then contact your provider.")  # fmt: skip
    latency = min(r.avg_ms or 0.0 for r in working)
    lost = max(r.loss_pct for r in working)
    grade = "warn" if lost or latency > cfg.latency_warn_ms else "pass"
    return _item("internet", grade, "Internet reachable", f"{latency:.0f} ms, {lost:g}% loss")


def _names(cfg: Config, names: tuple[str, ...]) -> AuditItem:
    failures = []
    for name in names:
        try:
            run_with_timeout(partial(socket.getaddrinfo, name, 443), cfg.timeout)
            return _item("dns", "pass", "Names are being looked up correctly")
        except (OSError, TimeoutError) as exc:
            kind = classify_gaierror(exc) if isinstance(exc, socket.gaierror) else "timeout"
            failures.append(f"{name}: {kind}")
    return _item("dns", "fail", "DNS is not working", "; ".join(failures),
                 "Set your DNS server to 1.1.1.1 or 8.8.8.8.")  # fmt: skip


def _captive(cfg: Config, url: str) -> AuditItem:
    parts = urlsplit(url)
    conn = http.client.HTTPConnection(parts.hostname or "", parts.port or 80, timeout=cfg.timeout)
    try:
        conn.connect()
        with deadline(conn.sock, cfg.timeout * 2):
            conn.request("GET", parts.path or "/", headers={"User-Agent": "netdoctor", "Connection": "close"})
            status = conn.getresponse().status
    except (OSError, http.client.HTTPException):
        return _item("captive-portal", "unknown", "Could not test for a login page",
                     "The test page could not be reached.")  # fmt: skip
    finally:
        conn.close()
    if status == 204:
        return _item("captive-portal", "pass", "No login page in the way")
    return _item("captive-portal", "fail", "A login page or filter is intercepting web traffic",
                 f"Expected HTTP 204, got {status}.", "Open your browser and sign in to the network.")  # fmt: skip


def _clock(cfg: Config, server: str) -> AuditItem:
    try:
        addresses = [a[4][0] for a in run_with_timeout(
            lambda: socket.getaddrinfo(server, 123, type=socket.SOCK_DGRAM), cfg.timeout)]  # fmt: skip
        result = protocols.probe("ntp", server, [str(a) for a in addresses[:3]], 123, cfg.timeout)
    except (OSError, TimeoutError):
        result = None
    if result is None or not result.ok:
        return _item("clock", "unknown", "Could not check the clock", "Time servers may be blocked here.")
    offset = abs(float(result.details["clock_offset_s"]))
    if offset > 5:
        return _item("clock", "fail", "Your computer's clock is wrong", f"Off by {offset:.0f} seconds.",
                     "Turn on automatic date and time.")  # fmt: skip
    return _item("clock", "pass", "Clock is accurate")


def check_internet(
    cfg: Config | None = None,
    *,
    names: tuple[str, ...] = DEFAULT_NAMES,
    captive_url: str | None = DEFAULT_CAPTIVE_URL,
    time_server: str | None = DEFAULT_TIME_SERVER,
) -> ConnectionReport:
    """Check this computer's connection. Contacts the reference sites and the endpoints above."""
    if cfg is not None and not cfg.third_party:
        raise ValueError("this check works by contacting other servers: not with a scope or third_party=False")
    cfg = cfg or Config()
    if not cfg.dns_compare:  # the privacy switch: no third party is contacted
        cfg = replace(cfg, reference=())
    items = []
    for family, label in ((socket.AF_INET, "IPv4"), (socket.AF_INET6, "IPv6")):
        has = netenv.has_route(family)
        grade = "pass" if has else ("info" if label == "IPv6" else "warn")
        items.append(_item(label.lower(), grade, f"{label} {'available' if has else 'not available'}"))
    internet, dns = _internet(cfg), _names(cfg, names)
    items += [internet, dns]
    if captive_url and cfg.reference:
        items.append(_captive(cfg, captive_url))
    if time_server and cfg.reference:
        items.append(_clock(cfg, time_server))
    proxies = sorted(k for k in os.environ if k.lower() in ("http_proxy", "https_proxy", "all_proxy"))
    if proxies:
        items.append(_item("proxy", "info", "A proxy is configured", f"{', '.join(proxies)}. NetDoctor connects "
                           "directly, so results can differ from your browser."))  # fmt: skip

    # the login-page test reaching its server proves the internet works
    web_works = any(i.id == "captive-portal" and i.grade == "pass" for i in items)
    if internet.grade == "fail" and web_works:
        blocked = _item("internet", "warn", "Internet reachable, but the two comparison addresses are blocked",
                        "A firewall may block 1.1.1.1 and 8.8.8.8.")  # fmt: skip
        items[items.index(internet)] = internet = blocked

    failed = {i.id: i for i in items if i.grade == "fail"}
    order = (("captive-portal", Culprit.YOUR_NETWORK), ("internet", Culprit.YOUR_NETWORK),
             ("dns", Culprit.YOUR_DNS), ("clock", Culprit.YOUR_NETWORK))  # fmt: skip
    for ident, culprit in order:
        if ident in failed:
            item = failed[ident]
            verdict = Verdict(culprit, "high", item.title + ".", item.fix, [i.title for i in failed.values()])
            break
    else:
        if internet.grade == "unknown":
            verdict = Verdict(Culprit.UNKNOWN, "low", "The connection could not be fully tested.", "", [])
        else:
            headline, advice = "Your internet connection is working.", "Nothing to do."
            if internet.grade == "warn":
                headline = f"Your internet connection is working, with a problem: {internet.detail or internet.title}"
                advice = "If things feel slow, move closer to the router or restart it."
            verdict = Verdict(Culprit.NONE, "high", headline, advice, [])
    return ConnectionReport(items, verdict)
